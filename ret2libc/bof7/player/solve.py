#!/usr/bin/env python3

from pwn import *

exe = ELF("./bof7_patched")
libc = ELF("./libc6-amd64_2.31-0ubuntu9.1_i386.so")
ld = ELF("./ld-2.31.so")

context.binary = exe


def conn():
    if args.LOCAL:
        r = process([exe.path])
        if args.DEBUG:
            gdb.attach(r)
    else:
        r = remote("addr", 1337)

    return r


def main():
    r = conn()

    # good luck pwning :)

    r.interactive()


if __name__ == "__main__":
    main()
