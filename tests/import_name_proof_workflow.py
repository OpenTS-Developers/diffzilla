"""Independent DLL identity and long-import expression controls. No PE executes."""
import argparse
from pathlib import Path
import struct
import tempfile

from import_names_workflow import Case, dll_descriptor, files, long_import, short_import

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--cli",type=Path,required=True)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-import-proof-") as temp:
        root=Path(temp)
        case=Case(args.cli.resolve(),root)
        controls=0
        def check(label,members,expected):
            nonlocal controls
            project=root/label
            case.run("new",project,"--image",case.image)
            case.run("seed",project,"--image",case.image)
            library=case.library(label+".lib",members)
            before=files(project)
            result=case.names(project,library,preview=True)
            assert expected in result.stdout,(label,result.stdout)
            assert files(project)==before
            if "0 renamed" in expected:
                applied=case.names(project,library)
                assert expected in applied.stdout and files(project)==before
            controls+=1
        descriptor=dll_descriptor("KERNEL32.dll")
        member=long_import("__imp__GetStdHandle@4","KERNEL32","GetStdHandle")
        check("named", [("entry/",member),("descriptor/",descriptor)],"1 renamed")
        check("missing-descriptor",[("entry/",member)],"0 renamed")
        check("wrong-short-dll",[("entry/",short_import("_GetStdHandle@4","KERNEL32.ocx",3))],"0 renamed")
        check("wrong-long-dll",[("entry/",member),("descriptor/",dll_descriptor("KERNEL32.ocx"))],"0 renamed")
        check("ambiguous-descriptor",[("entry/",member),("first/",descriptor),
                                     ("second/",dll_descriptor("KERNEL32.ocx"))],"1 ambiguous")
        broken_descriptor=bytearray(dll_descriptor("KERNEL32.ocx"))
        reloc=struct.unpack_from("<I",broken_descriptor,20+224+24)[0]
        struct.pack_into("<H",broken_descriptor,reloc+18,6)
        check("unreadable-competitor",[("entry/",member),("good/",descriptor),("bad/",bytes(broken_descriptor))],
              "1 ambiguous")
        oversized=descriptor+bytes(1024*1024)
        check("unbounded-competitor",[("entry/",member),("good/",descriptor),("bad/",oversized)],"1 ambiguous")
        other_definition=bytearray(long_import("__imp__Other","KERNEL32","Other"))
        symbols_at=struct.unpack_from("<I",other_definition,8)[0]
        struct.pack_into("<h",other_definition,symbols_at+5*18+12,1)
        check("non-descriptor-definition",[("entry/",member),("good/",descriptor),("other/",bytes(other_definition))],
              "1 ambiguous")
        check("zero-optional-header",[("entry/",member),("descriptor/",dll_descriptor("KERNEL32.dll",optional=False))],
              "1 renamed")
        # Three unsupported ways to encode a pointer must not become import names.
        raw5=100
        for kind in (6,20,11,0x7777):
            changed=bytearray(member);struct.pack_into("<H",changed,raw5+4+8,kind)
            check("unsupported-"+str(kind),[("entry/",bytes(changed)),("descriptor/",descriptor)],"0 renamed")
        for flag in (0x200, 0x800, 0x2000000):
            changed=bytearray(member)
            flags=struct.unpack_from("<I",changed,20+40+36)[0]
            struct.pack_into("<I",changed,20+40+36,flags|flag)
            check("storage-"+str(flag),[("entry/",bytes(changed)),("descriptor/",descriptor)],
                  "1 renamed" if flag==0x2000000 else "0 renamed")
        # A valid negative addend reaches back from an interior section label.
        changed=bytearray(member)
        symbols_at=struct.unpack_from("<I",changed,8)[0]
        struct.pack_into("<I",changed,raw5,0xfffffffe)
        struct.pack_into("<I",changed,symbols_at+2*18+8,2)
        check("signed-interior",[("entry/",bytes(changed)),("descriptor/",descriptor)],"1 renamed")
        changed=bytearray(member);struct.pack_into("<I",changed,raw5,0xffffffff)
        check("negative-underflow",[("entry/",bytes(changed)),("descriptor/",descriptor)],"0 renamed")
        # A relocation-bearing high-bit word is an expression, not ordinal 23.
        changed=bytearray(long_import("__imp__BadOrdinal","WSOCK32","Anything"))
        struct.pack_into("<I",changed,raw5,0x80000017)
        check("relocated-high-bit",[("entry/",bytes(changed)),
              ("descriptor/",dll_descriptor("WSOCK32.dll"))],"0 renamed")
        literal=bytearray(long_import("__imp__Ordinal","WSOCK32","Unused"))
        struct.pack_into("<I",literal,raw5,0x80000017)
        struct.pack_into("<H",literal,20+32,0) # No relocation in .idata$5.
        check("literal-ordinal",[("entry/",bytes(literal)),("descriptor/",dll_descriptor("WSOCK32.dll"))],"1 renamed")
        struct.pack_into("<I",literal,raw5,0x80010017)
        check("reserved-ordinal-bits",[("entry/",bytes(literal)),("descriptor/",dll_descriptor("WSOCK32.dll"))],
              "0 renamed")
    print(f"Import DLL proof: {controls} independent controls passed")
if __name__=="__main__":
    main()
