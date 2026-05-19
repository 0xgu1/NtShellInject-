## NtShellInject
In this case, used NTAPI NtQuerySystemInformation for enumerate Process. 
- This function is a Syscall and provides a wealth of information about the system.
- This function is exported in NTDLL.DLL module, that's why we use the GetProcAddress and GetModuleHandle APIs.
- More Info [Microsoft Document](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntqueryinformationprocess)

**IMPORTANT:** you need used [HellShell](https://github.com/NUL0x4C/HellShell) for Encrypted Your Shellcode on RC4. After replace arrays "Rc4CypherText" and "Rc4Key"

**DESCRIPTION:**
This tool allows you to inject shell code into a remote process passed to it as an argument; if the passed process is running on the victim's computer, it will be the target for injecting the shell code into that process's memory.

**Usage:**
```
.\NtShellInject.exe <NameProcess>

.\NtShellInject.exe Notepad.exe
```

