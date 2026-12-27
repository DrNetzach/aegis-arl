"""Private fixed-build helper. Only started with the system Python in isolated mode."""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2] / "Project-Aegis-V0.5-research"
PINS = {
 "arl5.reference":"024e6f7361948bf6bce6a41ebd42be16baff08c4db53d2374e1e7f701a988736",
 "research.language.explanation":"f4cedcf4582c6f0e463f73691c2cbab82394e46b22ba6c73a3ef044958692ad8",
 "research.language.batch":"f7f97c3d4b89b576bec868b1eb4faefcd0d6035eaf380501f02dd4ae3130afae",
 "research.language.reference":"b443f5e20c3b811ac6e67caef936299aa1a2f1d545b3f181e0891d8431a267d5",
 "arl4.front":"d921a200cc09bbcd74c23a2f8c9474c033044e3dadfc83a1d3913cf567744e34",
 "arl4.client":"dad5e84b1adeac1406500f7488d897d745fbdda9f59e36a9f355b0f1fcc4cfb8"
}
# Only the G0 Windows x64 binary was present and pinned; no ambient PATH lookup.
EXE = ROOT / "local" / "windows-x64" / "arl5.exe"
EXE_PIN = "c4b327a182d11c80acded68946e9ff8577cf52d7c9f4e63315a055b87282285e"
CAPS = (32768,65536,262144)
# Review-only allowlist: 63 audited historical pairs plus 7 G1 boundary
# cases, keyed by exact mode and frame SHA-256. New requests do not register
# themselves. Do not populate this table from caller inputs at runtime.
FIXTURE_PINS = frozenset((
 ("--ast5","137325baccd21835e15d36847162db0926c2c498164c6fbb15a562f5048e5e40"), # n014
 ("--ast5","165da8b958c5ba75c9e33bd28a39e1b1ba444ddd0913963f24dfdfe317a8bba8"), # n030
 ("--ast5","25d5645ed22a63a33045720667569977c3751e9ba15d59472919c6a902f30354"), # n028
 ("--ast5","2be1e17f48d49887df77f1f092fb80ad09fdbccd064c29e68c14ae92c4c9f8f8"), # mismatched mode
 ("--ast5","409a020162ddfd424054a51d6114dd2be649e8ff53b281e640278a1adf2f3f5a"), # n026
 ("--ast5","4b08dba685a332fb8703ed97811ff7d66edd507c0ca0225bbb7c360422fddb1e"), # n024
 ("--ast5","616462b5cb7e09e2b29cc83146ba55d4b726a4837825c6ddfce9324cae9168b1"), # MIG-TU
 ("--ast5","6217b3fc4425c17e8648ed75a98a481051e422386933aa7920e17906d14f735a"), # n022
 ("--ast5","87de99b32063595b9076bf0e9cb459deeec4b2dcdf70e4929fde49c052903733"), # MIG-FT
 ("--ast5","894f1cdce1a09e882c4907a9fafe638c31ca57ca3e4e0607b659bd5edf994684"), # MIG-TT
 ("--ast5","8af5e70e13a8e11444d88ca727c7ce268dc3febbb3c519054091838e2d1c2e09"), # n016
 ("--ast5","9348181298e08dfa39c96ee508841431fecd8c5c7da6788b527a418fba3c92ab"), # MIG-UF
 ("--ast5","a24726ce475bc8aee7702c5207c11111f69ea7e2f7423be7f4a0ea9ad96cc0dc"), # n032
 ("--ast5","a66a2f0ac7c84417da6f17e181755083b5fbfeea48bdd29bf95be3965558918e"), # n034
 ("--ast5","ad525520e2a02073f67bdf69fa38bb2c6867c201273ca61aef177bac21e3351d"), # n020
 ("--ast5","fcc2b420010e83398cd61cd883080bec8f36c8be644fd16cea20776b0986b195"), # n018
 ("--ast5","ffea47541a32e07ab7d9cfef5ae284c4efd6a032295d86218378c1d05b43638d"), # MIG-TF
 ("--text5","090da1bddf7b02804cfb4cf2b37e9f0070dd04880f21a151163b069a3728ea2d"), # n025
 ("--text5","12e3ff0c6a1239d7daea78d0dd12b1f72abbc771664a79ab221d14087da72c44"), # unused-field-ambiguous-ref
 ("--text5","146bc92fad5fdcb904243f5b187fbdc593f8233848a551f0a29da11174803d83"), # n023
 ("--text5","15ec7bf0b50732b49f8228e07d24365338f9e3ab994b00af08e5a3bffe55fd8b"), # empty semantic inputs
 ("--text5","165da8b958c5ba75c9e33bd28a39e1b1ba444ddd0913963f24dfdfe317a8bba8"), # n000
 ("--text5","2444f49c9a1c05be6b2f47c27b8234acb1f2591967f52c3ba33cd407c6203455"), # MIG-TU
 ("--text5","28ebd2eeb933e5e4a402eae2d8062df98dcb3fe33d1bdbbe844cdd82d0c5a929"), # n041
 ("--text5","2a4cb50d8fc20f77dade18289075e0d34fd21506be10e665f622ef1dc26b1fdf"), # n037
 ("--text5","2aadbef45b22991cead3c93f6f3032e7a023e3592c763e04af99bf68cfd760db"), # n039
 ("--text5","2b575ec14a70207db7fc84cfbcd1174c5b75c46942e678ee035a51f190c20f83"), # n004
 ("--text5","2be1e17f48d49887df77f1f092fb80ad09fdbccd064c29e68c14ae92c4c9f8f8"), # MIG-TT
 ("--text5","37e4ca000cebad991ab26d629f71bd2b33a03c0abefdfbb9171b1b57efd3a591"), # n001
 ("--text5","39988e650ed6f5976b4f732ce96ecdacde5cc7778ebfa40169dffb56f2a04069"), # n013
 ("--text5","3bac5968d17f0fae4ce56536216a9109028b168e413f0e2ed77d0b4a401baada"), # MIG-TF
 ("--text5","4006e548887de67508db655c8f9e32215d113cc9a20018a48f97990af6ed71e0"), # n012
 ("--text5","41c737cd16e057f88e2eef84dd8c072fdf19a5254b52deded28508c9689dd660"), # n015
 ("--text5","46e5de3c5f1294516f7541b44da7f1be3839cdee7fcb5afae84e636f5350b872"), # new-conflict
 ("--text5","47138d4117907bae344f04d7a3c6d7a1e27358c7ead1b43176a158605ed322a8"), # bench-1
 ("--text5","476e4dc074f0824900b9a3adf5edfe414bf439cfa75365160fa55f041ada51a7"), # unused-field-identical-ref
 ("--text5","4c4c462c079d41c6edc94fe78ab39ed03c186a8fb6d545be32641c292b6401be"), # n043
 ("--text5","54a87cd0021ca6cdc500cbfc7c4b205683c7b1d56cf0a52dc145efac62701664"), # bench-128
 ("--text5","572d6c3c9b240cd1a2c1421da0e23df0b5905c767633bb84c38662d73ccf68f0"), # n033
 ("--text5","582d2f19614807a0f7e7c465699b408f75c0483201450f0d3f2d51274e5d35c8"), # n009
 ("--text5","6ac7ff67e2b390d641f9ec6af9a96a95feeea0731d961cf6cf42a58f46465526"), # n002
 ("--text5","6c46e2d8b9f0e661a0e968097026050aec782b8749480d955e222ec2af31dc35"), # MIG-FT
 ("--text5","6cf2d881d71947ffe6ee551df7ef52ab21bd80716991fa7d3d3d4ae70a8a9f83"), # game
 ("--text5","77940804a98d21b5d0245ac73d41e720fe6d930626adcfd8f1e805c8168475e7"), # n031
 ("--text5","77e0638de6a2719832ff970ee71ee2231f0c401a8c5299824e2ca56d57973af0"), # MIG-UF
 ("--text5","791d33581212dcd91bc7b081f0c48187d501d35fe7805ed31424d5854fef936c"), # n011
 ("--text5","7f513e5baf8d9b7e0c6bfd08b7a38e9170cc66ff2473d90dce7d1e149f600e0a"), # n006
 ("--text5","8937429f6788cb0c85a9ab19e9e9ca7769c73e450a6389cfb61e54c6cbc6fc76"), # n021
 ("--text5","8b6c079e5eab0e3fc949305a362ad618a362c6833f29a928a30e60c193d460b6"), # n036
 ("--text5","8fdb9d4b8c8f55937751025ff884ea197f208349b622ff5893afb8f0eb041290"), # unused-field-invalid-source
 ("--text5","92d8c56bff94fa7398813dde2f80851aa614cf2a6837a4c4e429d05e023d6e59"), # n017
 ("--text5","946d8342d6cf2bf29f3990559921e2fc786165279deffa4d29b85c62052d7925"), # rendergrid
 ("--text5","9c26a87b8102453d5089288c691d12e459624a3b65eb64fa0cf1ee00a1064a37"), # n029
 ("--text5","a11941acb6df1ccbdbc3fa753da300974ef9923128bf95e197fde5418c753fe3"), # n038
 ("--text5","a857892e74eb6d4974b45cf30c836813e2adf7f21f8fb9e46f2de53d103bc330"), # n042
 ("--text5","b116f497b4c938f5258bee65207197b6415270832c7a43de6be0f4a30c80a8df"), # n005
 ("--text5","c20f95a1bc6f74364027f96aa6103cbb24791a40950132ca6d328fc8e2c57ce6"), # n007
 ("--text5","c38de3ea11ab5506a795991993fa6a9599acf328acd87cf9e26667573ffccc98"), # n010
 ("--text5","c42fbb435216ae971a3955f02e68f1bfddbb5f5bfbf9a7f5a74038caaeb1a352"), # new-stale
 ("--text5","cf0117417909992b8bd427de20ac3926af7e2d9dc54e59cefbd847dafc718575"), # n035
 ("--text5","d34abd80dc846056f6853f6cdbe7bd98c7a03c5af2abb4a65ded3981ab154d4b"), # new-unsupported
 ("--text5","d93110e31f82228a66ec2b7524d70a43b456ecfcdd739835ec769c4fcb71a438"), # n027
 ("--text5","dc3e26df998943ae9e64a733d20eebb0f263f189baa8ce1ad5e8ae56f7d394ca"), # new-not_configured
 ("--text5","deabde4ee82b722bca9debadf01b38a5103417f4cfba9ec91c0422e9cc617188"), # n019
 ("--text5","df548a5c43625a36ef5ed610fabd9d5ec20bdaa3849601a0dd73c3c6d744bae3"), # n003
 ("--text5","e16ac57d359cba5b52b51d9acb4bb85ca9c3ca0ce9d439b99c7df1c161a9d58c"), # unused-field-observed
 ("--text5","e3cb6b3f623766457b0300ba6682e57ed3122129c03e15350fb68226a0767881"), # n008
 ("--text5","eafb14bf66219a8e90953ce3cb37348b023f52c0db48c45e07157ca87f4e882d"), # new-unknown
 ("--text5","f3cfea38c92f69063c4c8c32642df964ff0c1f398a633d0497ee394cfb7284f6"), # n040
 ("--text5","f723a87314bcf590d5e2717f2db00a4ec2d2bbb67642cba95903ca3592eb0616"), # unused-field-base
))

def is_frozen_fixture(mode, frame):
    return (mode, hashlib.sha256(frame).hexdigest()) in FIXTURE_PINS


class Missing(Exception):
    pass

def verified(path, pin):
    if path.resolve() != path or not path.is_file():
        raise Missing()
    # Bound even dependency loading; changed oversized dependencies need no read.
    cap = 16 * 1024**2 if path == EXE else 512 * 1024
    with path.open("rb") as f:
        data = f.read(cap + 1)
    if len(data) > cap:
        raise Missing()
    if hashlib.sha256(data).hexdigest() != pin:
        raise Missing()
    return data

def module(name):
    parent, _, short = name.rpartition(".")
    shell = ModuleType(name)
    shell.__package__ = parent
    if name in PINS:
        path = ROOT.joinpath(*name.split(".")).with_suffix(".py")
        code = verified(path, PINS[name])
        shell.__file__ = str(path)
    else:
        shell.__path__ = []
        code = None
    sys.modules[name] = shell
    if parent:
        setattr(sys.modules[parent], short, shell)
    if code is not None:
        # Only the exact SHA-pinned historical Python module is compiled; incoming
        # rule text is never Python and is never passed to exec/compile.
        exec(compile(code, str(path), "exec", dont_inherit=True), shell.__dict__)
    return shell

def serve():
    if sys.argv[1:] not in (["--text5","python-fixture"],["--ast5","python-fixture"],["--text5","rust"],["--ast5","rust"]):
        return 64
    frame = sys.stdin.buffer.read(13 + sum(CAPS))
    if len(frame) < 12:
        return 2
    a,b,c = struct.unpack_from(">III", frame)
    if any(x > n for x,n in zip((a,b,c),CAPS)) or len(frame) != 12+a+b+c:
        return 2
    mode, backend = sys.argv[1:]
    if backend == "python-fixture":
        # The isolated helper independently checks the pin before loading any
        # old reference or executing a rule; the caller API is not trusted.
        if not is_frozen_fixture(mode, frame):
            return 65
        module("arl5")
        ref = module("arl5.reference")
        raw = ref.wire(ref.evaluate(frame[12:12+a],frame[12+a:12+a+b],frame[12+a+b:],
                                    ast=mode=="--ast5"))
    else:
        if os.name!="nt":
            raise Missing()
        verified(EXE, EXE_PIN)
        # Ignore both caller override variables; historical module uses this setting.
        os.environ["ARL5_EXE"] = str(EXE)
        for n in ("research","research.language","research.language.reference",
                  "research.language.explanation","research.language.batch","arl4","arl4.front"):
            module(n)
        worker = module("arl4.client").Worker
        with worker(mode[2:],timeout=3,cap=32*1024**2) as w:
            raw = w.send(frame)
    if len(raw)+1 > 512*1024:
        return 74
    sys.stdout.buffer.write(raw+b"\n")
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(serve())
    except Missing:
        raise SystemExit(69)
    except (OSError,TimeoutError,ValueError,RuntimeError):
        raise SystemExit(74)
