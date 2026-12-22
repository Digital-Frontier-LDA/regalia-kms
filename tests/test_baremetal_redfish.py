"""deploy/baremetal/redfish.py: the iLO client the drills (#495) and D32's G1 fence (#432) share, against a stand-in
Redfish service, and its certificate pin against a real local TLS server."""
import datetime
import hashlib
import json
import os
import socket
import ssl
import tempfile
import threading
import types
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from deploy.baremetal import redfish
from deploy.baremetal.membership import Refused

ILO4_TYPES = ["On", "ForceOff", "ForceRestart", "Nmi", "PushPowerButton"]


ESP = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
UKI = "HD(1,GPT,%s,0x800,0x100000)/\\EFI\\Linux\\kms-7.efi" % ESP
ELSEWHERE = ("PciRoot(0x0)/Pci(0x1D,0x0)/USB(0x2,0x0)/" + UKI, "MAC(3863BB000000,0x0)/IPv4(0.0.0.0)", "Uri(http://192.0.2.1/kms-7.efi)",
             "HD(1,MBR,0x1,0x800,0x100000)/\\EFI\\Linux\\kms-7.efi", "CDROM(0x1,0x800,0x100000)/\\EFI\\Linux\\kms-7.efi",
             UKI.replace("Linux", "BOOT"), UKI.replace("kms-7", "..\\BOOT\\x"), UKI + " init=/bin/sh", UKI + "\n", "", None)


def override(**change):
    return {"Boot": dict({"BootSourceOverrideEnabled": "Once", "BootSourceOverrideTarget": "UefiTarget", "UefiTargetBootSourceOverride": UKI}, **change)}


class StandIn:
    """A Redfish service as iLO 4 answers: a system that turns Off (or On) `lag` polls after a reset."""

    def __init__(self, serial="CZJ1234567", power="On", firmware="2.82 Feb 06 2023", types=None, lag=2, reset_status=200):
        self.serial, self.power, self.firmware, self.lag, self.reset_status = serial, power, firmware, lag, reset_status
        self.types = ILO4_TYPES if types is None else types
        self.posts, self.pending = [], None
        self.secure = {"SecureBootEnable": True, "SecureBootCurrentState": True}
        self.boot, self.patches, self.takes = {"BootSourceOverrideEnabled": "Disabled"}, [], True

    def request(self, method, path, body=None):
        # The iLO's own spelling, NOT redfish.SYSTEM: comparing against the constant would accept whatever it says.
        # A slash-less path gets the 308 iLO 4 answers (#670).
        if not path.endswith("/"):
            return 308, None
        if method == "GET" and path == "/redfish/v1/Systems/1/":
            if self.pending:
                self.pending[1] -= 1
                if self.pending[1] <= 0:
                    self.power, self.pending = self.pending[0], None
            action = {"target": "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset/"}
            if self.types is not False:
                action["ResetType@Redfish.AllowableValues"] = self.types
            return 200, {"SerialNumber": self.serial, "Model": "ProLiant DL360 Gen9", "Manufacturer": "HPE", "PowerState": self.power,
                         "Boot": dict(self.boot, BootSourceOverrideSupported=["None", "UefiTarget"]), "Actions": {"#ComputerSystem.Reset": action}}
        if method == "GET" and path == "/redfish/v1/Managers/1/":
            return 200, {"FirmwareVersion": self.firmware}
        if method == "GET" and path == "/redfish/v1/Systems/1/SecureBoot/":
            return 200, self.secure
        if method == "PATCH" and path == "/redfish/v1/Systems/1/":
            self.patches.append(body)
            if self.takes:
                self.boot.update(body["Boot"])
            return 200, None
        if method == "POST" and path.endswith("ComputerSystem.Reset/"):
            self.posts.append(body)
            if self.reset_status == 200:
                self.pending = [{"ForceOff": "Off", "On": "On"}.get(body["ResetType"], self.power), self.lag]
            return self.reset_status, None
        return 404, None


class Clock:
    def __init__(self):
        self.ms = 1_000_000

    def __call__(self):
        return self.ms

    def sleep(self, seconds):
        self.ms += int(seconds * 1000)


def client(service, serial="CZJ1234567"):
    clock = Clock()
    return redfish.Client(service, serial, "ilo-b.mgmt", "ab" * 32, clock=clock, sleep=clock.sleep)


class Power(unittest.TestCase):
    def test_force_off_is_done_only_when_the_readback_says_off(self):
        service = StandIn(lag=3)
        record = client(service).force_off()
        self.assertEqual(service.posts, [{"ResetType": "ForceOff"}])
        self.assertEqual((record["outcome"], record["reset_type"], record["serial"]), ("Off", "ForceOff", "CZJ1234567"))
        self.assertEqual([r["power"] for r in record["readbacks"]], ["On", "On", "On", "Off"])     # before, then each poll
        self.assertTrue(all(isinstance(r["at_ms"], int) for r in record["readbacks"]))
        self.assertEqual((record["firmware"], record["cert_sha256"], record["power_before"]), ("2.82 Feb 06 2023", "ab" * 32, "On"))

    def test_power_on_is_force_off_s_undo_and_the_journal_s(self):
        service = StandIn(power="Off", lag=1)
        record = redfish.undoers(lambda node: client(service))["power-on"]("b")
        self.assertEqual((service.posts, record["outcome"]), ([{"ResetType": "On"}], "On"))

    def test_force_restart_is_sent_to_a_server_that_reads_on(self):
        """The undo of a restart that did not come back (d9 on #504): a hung server is still On, so On would do nothing."""
        service = StandIn(power="On", lag=1)
        record = client(service).force_restart()
        self.assertEqual(service.posts, [{"ResetType": "ForceRestart"}])
        self.assertEqual((record["action"], record["reset_type"], record["outcome"]), ("power-cycle", "ForceRestart", "On"))

    def test_force_restart_powers_on_a_server_found_off(self):
        service = StandIn(power="Off", lag=1)
        record = client(service).force_restart()
        self.assertEqual((service.posts, record["action"], record["outcome"]), ([{"ResetType": "On"}], "power-cycle", "On"))

    def test_the_journal_s_undoers_cover_both_power_faults(self):
        service = StandIn(power="On", lag=1)
        undo = redfish.undoers(lambda node: client(service))
        self.assertEqual(sorted(undo), ["power-cycle", "power-on"])
        self.assertEqual(undo["power-cycle"]("b")["reset_type"], "ForceRestart")

    def test_already_in_the_state_sends_nothing(self):
        service = StandIn(power="Off")
        record = client(service).force_off()
        self.assertEqual((service.posts, record["outcome"]), ([], "already Off: nothing sent"))

    def test_one_failed_poll_is_a_readback_and_the_fence_still_completes(self):
        """3e on #501: a single iLO timeout mid-poll must not end a fence whose next readback says Off."""
        service = StandIn(lag=3)
        real, calls = service.request, {"n": 0}

        def flaky(method, path, body=None):
            if method == "GET" and path == redfish.SYSTEM and service.posts:
                calls["n"] += 1
                if calls["n"] == 1:
                    raise Refused("the iLO at ilo-b.mgmt did not answer GET /redfish/v1/Systems/1: timed out")
            return real(method, path, body)
        service.request = flaky
        record = client(service).force_off()
        self.assertEqual(record["outcome"], "Off")
        self.assertIn("timed out", record["readbacks"][1]["error"])
        self.assertEqual(record["readbacks"][-1]["power"], "Off")

    def test_another_server_answering_mid_poll_ends_it_at_once(self):
        service = StandIn(lag=5)
        real = service.request

        def swapped(method, path, body=None):
            status, answer = real(method, path, body)
            if method == "GET" and path == redfish.SYSTEM and service.posts:
                answer = dict(answer, SerialNumber="CZJ0000000")
            return status, answer
        service.request = swapped
        with self.assertRaisesRegex(redfish.WrongServer, "changed servers mid-action"):
            client(service).force_off()

    def test_already_off_is_fenced_on_the_readback_alone(self):
        record = client(StandIn(power="Off")).force_off()
        self.assertEqual((record["reset_type"], record["readbacks"][0]["power"]), (None, "Off"))
        self.assertIn("accepts it as fenced on that readback", redfish.Client.force_off.__doc__)

    def test_a_server_that_does_not_go_off_in_time_is_a_refusal_with_its_readbacks(self):
        service = StandIn(lag=10 ** 6)
        with self.assertRaisesRegex(Refused, r"did not read Off within 60 s after ForceOff \(last 'On'\): readbacks"):
            client(service).force_off()


class Refusals(unittest.TestCase):
    def test_the_wrong_box_is_never_touched(self):
        service = StandIn(serial="CZJ7654321")
        with self.assertRaisesRegex(Refused, r"manages server 'CZJ7654321', not CZJ1234567: nothing is done to it"):
            client(service).force_off()
        self.assertEqual(service.posts, [])

    def test_a_reset_type_the_ilo_does_not_list_is_never_sent(self):
        service = StandIn(types=["On", "ForceRestart"])
        with self.assertRaisesRegex(Refused, r"does not offer ResetType ForceOff \(it offers ForceRestart, On\): nothing was sent"):
            client(service).force_off()
        self.assertEqual(service.posts, [])

    def test_no_allowable_values_means_nothing_is_assumed(self):
        service = StandIn(types=False)
        with self.assertRaisesRegex(Refused, r"lists no ResetType@Redfish.AllowableValues: nothing is assumed"):
            client(service).force_off()
        self.assertEqual(service.posts, [])

    def test_firmware_below_redfish_is_refused(self):
        for firmware, refused in (("2.20 May 20 2015", True), ("2.30 Sep 09 2015", False), ("iLO 4 v2.82", False), ("unknown", True)):
            with self.subTest(firmware=firmware):
                service = StandIn(firmware=firmware)
                if refused:
                    with self.assertRaises(Refused):
                        client(service).discover()
                else:
                    self.assertEqual(client(service).discover()["firmware"], firmware)

    def test_a_reset_the_ilo_refuses_is_said(self):
        service = StandIn(reset_status=400)
        with self.assertRaisesRegex(Refused, r"refused ResetType ForceOff with HTTP 400"):
            client(service).force_off()

    def test_ilo_4_s_reset_types_have_no_graceful_restart(self):
        """Pinned from the design (#495): a graceful restart is in-band, never this client's. To be confirmed on our iLO
        firmware by the discovery this client records."""
        self.assertNotIn("GracefulRestart", ILO4_TYPES)
        self.assertFalse(hasattr(redfish.Client, "graceful_restart"))

    def test_the_password_file_must_be_the_caller_s_and_0600(self):
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: [os.unlink(os.path.join(d, n)) for n in os.listdir(d)] and None or os.rmdir(d))
        path = os.path.join(d, "pw")
        with open(path, "w") as f:
            f.write("s3cret\n")
        os.chmod(path, 0o644)
        with self.assertRaisesRegex(Refused, "mode 0600"):
            redfish.read_password(path)
        os.chmod(path, 0o600)
        self.assertEqual(redfish.read_password(path), "s3cret")
        os.symlink(path, os.path.join(d, "link"))
        with self.assertRaisesRegex(Refused, "mode 0600"):
            redfish.read_password(os.path.join(d, "link"))


class Allowed(unittest.TestCase):
    """regalia-kms-fvg: with the same credentials an iLO boots a server from media it is given, or opens its console. This client
    asks for power and for one boot of an image on a disk, whatever its caller or the iLO says, and refuses the rest before it connects."""
    RESET = "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset/"

    def setUp(self):
        self.connected = []

        def connect():
            self.connected.append(1)
            raise OSError("connected")
        self.transport = redfish.PinnedHTTPS("127.0.0.1", "00" * 32, "fence", "pw")
        self.transport._connect = connect

    def test_reads_and_the_three_resets_are_sent(self):
        for request in (("GET", redfish.SYSTEM), ("GET", "/redfish/v1/AccountService/Accounts/")) + tuple(
                ("POST", path, {"ResetType": kind}) for path in (self.RESET, self.RESET[:-1]) for kind in ("On", "ForceOff", "ForceRestart")):
            with self.subTest(request=request), self.assertRaisesRegex(OSError, "connected"):
                self.transport.request(*request)
        self.assertEqual(len(self.connected), 8)

    def test_one_boot_of_an_image_on_a_disk_is_sent_and_no_other_boot(self):
        for body in (override(), redfish.CLEARED):
            with self.subTest(body=body), self.assertRaisesRegex(OSError, "connected"):
                self.transport.request("PATCH", redfish.SYSTEM, body)
        del self.connected[:]
        for name, body in [("path %r" % (path,), override(UefiTargetBootSourceOverride=path)) for path in ELSEWHERE] + [
                ("target " + str(t), override(BootSourceOverrideTarget=t)) for t in ("Cd", "Usb", "Pxe", "UefiHttp", "UefiShell", "Hdd", "BiosSetup", None)] + [
                ("for good", override(BootSourceOverrideEnabled="Continuous")), ("a mode too", override(BootSourceOverrideMode="Legacy")),
                ("a setting too", dict(override(), AssetTag="x")), ("no path", {"Boot": {"BootSourceOverrideEnabled": "Once", "BootSourceOverrideTarget": "UefiTarget"}})]:
            with self.subTest(name), self.assertRaisesRegex(Refused, "is not sent"):
                self.transport.request("PATCH", redfish.SYSTEM, body)
        self.assertEqual(self.connected, [])

    def test_everything_else_is_refused_before_the_connection(self):
        boot = {"Boot": {"BootSourceOverrideTarget": "Cd", "BootSourceOverrideEnabled": "Once"}}
        for request in (("PATCH", redfish.SYSTEM, boot), ("PATCH", redfish.SYSTEM + "Bios/Settings/", {"SecureBoot": "Disabled"}),
                        ("PUT", redfish.SYSTEM, boot), ("DELETE", "/redfish/v1/AccountService/Accounts/1/"),
                        ("POST", "/redfish/v1/Managers/1/Actions/Manager.Reset/", {"ResetType": "ForceRestart"}),
                        ("POST", "/redfish/v1/Managers/1/VirtualMedia/2/Actions/Oem/Hp/HpiLOVirtualMedia.InsertVirtualMedia/", {"Image": "http://192.0.2.1/x.iso"}),
                        ("POST", "/redfish/v1/AccountService/Accounts/", {"UserName": "x"}), ("POST", self.RESET + "../x", {"ResetType": "On"}),
                        ("POST", self.RESET, {"ResetType": "Nmi"}), ("POST", self.RESET, {"ResetType": "PushPowerButton"}),
                        ("POST", self.RESET, dict(boot, ResetType="On")), ("POST", self.RESET, None), ("GET", "/rest/v1/", None),
                        ("GET", redfish.SYSTEM, boot)):
            with self.subTest(request=request), self.assertRaisesRegex(Refused, "nothing was sent|is not sent"):
                self.transport.request(*request)
        self.assertEqual(self.connected, [])

    def test_an_ilo_that_names_another_action_as_the_reset_is_refused(self):
        service = StandIn()
        real = service.request

        def lying(method, path, body=None):
            status, answer = real(method, path, body)
            if path == redfish.SYSTEM:
                answer["Actions"]["#ComputerSystem.Reset"]["target"] = "/redfish/v1/Managers/1/Actions/Manager.Reset/"
            return status, answer
        service.request = lying
        with self.assertRaisesRegex(Refused, "no ComputerSystem.Reset action of this system"):
            client(service).force_off()
        self.assertEqual(service.posts, [])


class BootSigned(unittest.TestCase):
    """The one boot override (regalia-kms-fvg): the signed image, once, under Secure Boot."""

    def refused(self, reason, service, *args, patches=()):
        with self.assertRaisesRegex(Refused, reason):
            client(service).boot_signed(*args)
        self.assertEqual(service.patches, list(patches))

    def test_the_signed_image_is_set_for_the_next_boot_and_read_back(self):
        service = StandIn()
        record = client(service).boot_signed("kms-7", ESP.upper(), UKI)
        self.assertEqual((record["action"], record["image"], record["serial"]), ("boot-signed", "kms-7", "CZJ1234567"))
        self.assertEqual((service.patches, service.posts), ([override()], []))                 # set, and nothing was reset

    def test_nothing_is_set_unless_secure_boot_is_on_now_and_at_the_next_boot(self):
        for secure in ({}, {"SecureBootEnable": True}, {"SecureBootEnable": True, "SecureBootCurrentState": False},
                       {"SecureBootEnable": False, "SecureBootCurrentState": True}, {"SecureBootEnable": "true", "SecureBootCurrentState": 1}):
            with self.subTest(secure=secure):
                service = StandIn()
                service.secure = secure
                self.refused("does not say that Secure Boot is on", service, "kms-7", ESP, UKI)

    def test_another_medium_partition_or_image_is_refused(self):
        for path in ELSEWHERE:
            with self.subTest(path=path):
                self.refused("never names removable, network or HTTP media", StandIn(), "kms-7", ESP, path)
        self.refused("not on the server's ESP", StandIn(), "kms-7", ESP.replace("0f", "1f"), UKI)
        self.refused("not the signed image", StandIn(), "kms-8", ESP, UKI)
        self.refused("serial|server", StandIn(serial="CZJ7654321"), "kms-7", ESP, UKI)

    def test_an_override_that_reads_back_otherwise_is_cleared_and_refused(self):
        service = StandIn()
        service.takes = False
        self.refused("reads back another boot override", service, "kms-7", ESP, UKI, patches=[override(), redfish.CLEARED])

    def test_each_check_is_what_refuses(self):
        """The module with one check taken out does what the check stops."""
        with open(redfish.__file__) as f:
            text = f.read()

        def without(old):
            self.assertEqual(text.count(old), 1, old)
            made = types.ModuleType("redfish_mutant")
            exec(compile(text.replace(old, "True"), "redfish_mutant.py", "exec"), made.__dict__)
            return made
        service, clock = StandIn(), Clock()
        service.secure = {"SecureBootEnable": False, "SecureBootCurrentState": False}
        mutant = without('secure.get("SecureBootEnable") is True and secure.get("SecureBootCurrentState") is True')
        mutant.Client(service, "CZJ1234567", "ilo-b.mgmt", "ab" * 32, clock=clock, sleep=clock.sleep).boot_signed("kms-7", ESP, UKI)
        self.assertEqual(service.patches, [override()])
        mutant = without('UEFI_UKI.fullmatch(boot["UefiTargetBootSourceOverride"]) is not None')
        usb = override(UefiTargetBootSourceOverride=ELSEWHERE[0])
        mutant.allowed("PATCH", redfish.SYSTEM, usb)
        with self.assertRaisesRegex(Refused, "is not sent"):
            redfish.allowed("PATCH", redfish.SYSTEM, usb)


class PasswordFd(unittest.TestCase):
    """#520: the drills' command reads the owner-card-encrypted iLO password from a pipe (3< <(gpg --decrypt ...)), as the
    fence does, so it is never decrypted to a file. Tested through main(), the argv an operator types."""

    ARGS = ["status", "--ilo", "192.0.2.10", "--serial", "CZ0001", "--cert-sha256", "00" * 32, "--user", "fence"]

    def setUp(self):
        self.given = []
        test = self

        class Transport:
            def __init__(self, ilo, cert_sha256, user, password, **kw):
                test.given.append(password)

        class Client:
            def __init__(self, *args):
                pass

            def discover(self):
                return {"serial": "CZ0001"}

        self.patch("PinnedHTTPS", Transport)
        self.patch("Client", Client)

    def patch(self, name, value):
        old = getattr(redfish, name)
        setattr(redfish, name, value)
        self.addCleanup(setattr, redfish, name, old)

    def run_main(self, *extra):
        import contextlib
        import io
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = redfish.main(self.ARGS + list(extra))
        return code, err.getvalue()

    def pipe(self, data):
        r, w = os.pipe()
        os.write(w, data)
        os.close(w)
        return r

    def closed(self, fd):
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_a_password_on_a_pipe_reaches_the_transport_and_the_pipe_is_closed(self):
        fd = self.pipe(b"s3cret\n")
        self.assertEqual(self.run_main("--password-fd", str(fd)), (0, ""))
        self.assertEqual(self.given, ["s3cret"])
        self.closed(fd)

    def test_one_line_without_its_newline_is_the_same_password(self):
        self.assertEqual(self.run_main("--password-fd", str(self.pipe(b"s3cret")))[0], 0)
        self.assertEqual(self.given, ["s3cret"])

    def test_a_file_on_disk_is_never_read_as_the_descriptor(self):
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: (os.unlink(os.path.join(d, "pw")), os.rmdir(d)))
        with open(os.path.join(d, "pw"), "w") as f:
            f.write("s3cret\n")
        os.chmod(os.path.join(d, "pw"), 0o600)
        fd = os.open(os.path.join(d, "pw"), os.O_RDONLY)
        code, err = self.run_main("--password-fd", str(fd))
        self.assertEqual(code, 1)
        self.assertIn("not a pipe or a sealed memfd", err)
        self.assertEqual(self.given, [])
        self.closed(fd)

    def test_what_is_not_one_password_is_refused_before_any_connection(self):
        for data, reason in ((b"", "holds nothing"), (b"\n", "is empty"), (b"one\ntwo\n", "more than one line"),
                             (b"cr\r\n", "more than one line"), (b"nul\0\n", "more than one line"),
                             (b"\xff\xfe\n", "not UTF-8")):
            with self.subTest(data=data):
                del self.given[:]                                  # each case judged alone, never by a leak from the last
                code, err = self.run_main("--password-fd", str(self.pipe(data)))
                self.assertEqual(code, 1)
                self.assertIn(reason, err)
                self.assertNotIn("two", err)                       # a refusal never echoes the secret
                self.assertEqual(self.given, [])

    def test_a_descriptor_that_is_not_open_or_is_stdin_is_refused(self):
        r = self.pipe(b"x")
        os.close(r)
        for fd, reason in ((r, "is not open"), (0, "above 2")):
            with self.subTest(fd=fd):
                del self.given[:]
                code, err = self.run_main("--password-fd", str(fd))
                self.assertEqual((code, self.given), (1, []))
                self.assertIn(reason, err)

    def test_the_descriptor_and_the_file_are_one_or_the_other(self):
        import contextlib
        import io
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            redfish.main(self.ARGS + ["--password-fd", "3", "--password-file", "/nonexistent"])
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(self.given, [])

    def test_the_bytes_read_are_zeroed(self):
        held = []
        read = redfish.keyfd.read
        self.patch("keyfd", type("K", (), {"read": staticmethod(lambda fd, what: held.append(read(fd, what)) or held[-1]),
                                           "zero": staticmethod(redfish.keyfd.zero)}))
        self.assertEqual(self.run_main("--password-fd", str(self.pipe(b"s3cret\n")))[0], 0)
        self.assertEqual(bytes(held[0]), bytes(7))


def self_signed():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ILO-STANDIN")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    return key, cert


class Pin(unittest.TestCase):
    """The pin against a real TLS server on loopback: a mismatched certificate refuses BEFORE the request (and the
    credentials in it) is sent; the pinned one is answered."""

    def setUp(self):
        key, cert = self_signed()
        self.digest = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: [os.unlink(os.path.join(d, n)) for n in os.listdir(d)] and None or os.rmdir(d))
        cert_path, key_path = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(key_path, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2                # as the client requires (CodeQL on #516)
        context.load_cert_chain(cert_path, key_path)
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.port = self.listener.getsockname()[1]
        self.received = []

        def serve():
            while True:
                try:
                    raw, _ = self.listener.accept()
                except OSError:
                    return
                try:
                    with context.wrap_socket(raw, server_side=True) as conn:
                        data = conn.recv(65536)
                        self.received.append(data)
                        if data:
                            body = json.dumps({"FirmwareVersion": "2.82"}).encode()
                            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
                except (ssl.SSLError, OSError):
                    pass
        self.thread = threading.Thread(target=serve, daemon=True)
        self.thread.start()
        self.addCleanup(self.listener.close)

    def test_the_pinned_certificate_is_answered(self):
        transport = redfish.PinnedHTTPS("127.0.0.1", self.digest, "fence", "pw", timeout=5, port=self.port)
        self.assertEqual(transport.request("GET", redfish.MANAGER), (200, {"FirmwareVersion": "2.82"}))
        self.assertIn(b"Authorization: Basic ", self.received[-1])

    def test_another_certificate_is_refused_and_nothing_is_sent(self):
        transport = redfish.PinnedHTTPS("127.0.0.1", "00" * 32, "fence", "pw", timeout=5, port=self.port)
        with self.assertRaisesRegex(Refused, r"presents certificate %s, not the pinned 0{64}: nothing was sent" % self.digest):
            transport.request("GET", redfish.MANAGER)
        self.assertFalse(any(b"Authorization" in r for r in self.received))

    def test_every_path_the_drills_and_the_fence_use_goes_through_the_pin(self):
        """05 on #516: the pin-before-credentials guarantee is the client's, so every caller has it: discover, the
        fence's force_off, and the drills' power_on, force_restart and undoers, each refused with nothing sent."""
        client = redfish.Client(redfish.PinnedHTTPS("127.0.0.1", "00" * 32, "fence", "pw", timeout=5, port=self.port), "CZJ1234567",
                                "127.0.0.1")
        undo = redfish.undoers(lambda node: client)
        for name, call in (("discover", client.discover), ("force_off", client.force_off), ("power_on", client.power_on),
                           ("force_restart", client.force_restart), ("undo power-on", lambda: undo["power-on"]("b")),
                           ("undo power-cycle", lambda: undo["power-cycle"]("b"))):
            with self.subTest(path=name), self.assertRaisesRegex(Refused, "not the pinned 0{64}: nothing was sent"):
                call()
        self.assertFalse(any(b"Authorization" in r for r in self.received))

    def test_the_pin_s_form_is_checked(self):
        with self.assertRaisesRegex(Refused, "64 lowercase hex"):
            redfish.PinnedHTTPS("127.0.0.1", "AB" * 32, "fence", "pw")

    def test_a_bare_ipv6_literal_is_refused(self):
        """HTTPSConnection takes no bare IPv6 literal: the iLOs are named or IPv4 on the management network (3e)."""
        with self.assertRaisesRegex(Refused, "not a host name or address"):
            redfish.PinnedHTTPS("fd00::1", "ab" * 32, "fence", "pw")


if __name__ == "__main__":
    unittest.main()
