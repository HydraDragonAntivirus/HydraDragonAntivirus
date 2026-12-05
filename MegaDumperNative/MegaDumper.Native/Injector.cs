using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

namespace Mega_Dumper
{
    public static class Injector
    {
        private const uint PROCESS_ALL_ACCESS = 0x001F0FFF;
        private const uint MEM_COMMIT = 0x00001000;
        private const uint MEM_RESERVE = 0x00002000;
        private const uint MEM_RELEASE = 0x00008000;
        private const uint PAGE_READWRITE = 0x04;
        private const uint CREATE_SUSPENDED = 0x04;
        private const uint INFINITE = 0xFFFFFFFF;
        private const uint WAIT_OBJECT_0 = 0x00000000;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2;
            public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess, hThread;
            public int dwProcessId, dwThreadId;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr addr, UIntPtr size, uint type, uint prot);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool VirtualFreeEx(IntPtr h, IntPtr addr, UIntPtr size, uint type);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool WriteProcessMemory(IntPtr h, IntPtr addr, byte[] buf, UIntPtr size, out UIntPtr written);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateRemoteThread(IntPtr h, IntPtr sa, UIntPtr stack, IntPtr start, IntPtr param, uint flags, out int tid);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr h, uint ms);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeThread(IntPtr h, out uint code);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr h);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr GetModuleHandleW(string name);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr mod, string name);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessW(string app, string cmd, IntPtr pa, IntPtr ta, bool inherit,
            uint flags, IntPtr env, string cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr hThread);

        public static bool IsProcessAlive(int pid)
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                return !p.HasExited;
            }
            catch
            {
                return false;
            }
        }

        public static bool InjectDll(int pid, string dllPath, out string error)
        {
            error = null;
            string full = Path.GetFullPath(dllPath);
            if (!File.Exists(full))
            {
                error = $"DLL not found: {full}";
                return false;
            }

            byte[] pathBytes = System.Text.Encoding.Unicode.GetBytes(full + "\0");
            IntPtr hProc = OpenProcess(PROCESS_ALL_ACCESS, false, pid);
            if (hProc == IntPtr.Zero)
            {
                error = $"OpenProcess({pid}) failed: {new Win32Exception(Marshal.GetLastWin32Error()).Message}";
                return false;
            }

            IntPtr remote = IntPtr.Zero;
            IntPtr hThread = IntPtr.Zero;
            try
            {
                remote = VirtualAllocEx(hProc, IntPtr.Zero, (UIntPtr)pathBytes.Length, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (remote == IntPtr.Zero)
                {
                    error = $"VirtualAllocEx failed: {new Win32Exception(Marshal.GetLastWin32Error()).Message}";
                    return false;
                }
                if (!WriteProcessMemory(hProc, remote, pathBytes, (UIntPtr)pathBytes.Length, out _))
                {
                    error = $"WriteProcessMemory failed: {new Win32Exception(Marshal.GetLastWin32Error()).Message}";
                    return false;
                }

                IntPtr kernel32 = GetModuleHandleW("kernel32.dll");
                IntPtr loadLibrary = GetProcAddress(kernel32, "LoadLibraryW");
                if (loadLibrary == IntPtr.Zero)
                {
                    error = "GetProcAddress(LoadLibraryW) failed";
                    return false;
                }

                hThread = CreateRemoteThread(hProc, IntPtr.Zero, UIntPtr.Zero, loadLibrary, remote, 0, out _);
                if (hThread == IntPtr.Zero)
                {
                    error = $"CreateRemoteThread failed: {new Win32Exception(Marshal.GetLastWin32Error()).Message}";
                    return false;
                }

                uint wait = WaitForSingleObject(hThread, 20000);
                if (wait != WAIT_OBJECT_0)
                {
                    error = $"LoadLibraryW did not finish (wait={wait})";
                    return false;
                }
                GetExitCodeThread(hThread, out uint moduleBase);
                if (moduleBase == 0)
                {
                    error = "LoadLibraryW returned NULL inside the target";
                    return false;
                }
                return true;
            }
            finally
            {
                if (hThread != IntPtr.Zero) CloseHandle(hThread);
                if (remote != IntPtr.Zero) VirtualFreeEx(hProc, remote, UIntPtr.Zero, MEM_RELEASE);
                CloseHandle(hProc);
            }
        }

        public static bool LaunchAndInject(string exePath, string arguments, string dllPath, string workingDir, out int pid, out string error)
        {
            pid = 0;
            error = null;
            string fullExe = Path.GetFullPath(exePath);
            if (!File.Exists(fullExe))
            {
                error = $"Executable not found: {fullExe}";
                return false;
            }
            string cmd = string.IsNullOrEmpty(arguments) ? "\"" + fullExe + "\"" : "\"" + fullExe + "\" " + arguments;
            var si = new STARTUPINFO();
            si.cb = Marshal.SizeOf(si);
            if (!CreateProcessW(fullExe, cmd, IntPtr.Zero, IntPtr.Zero, false, CREATE_SUSPENDED,
                    IntPtr.Zero, string.IsNullOrEmpty(workingDir) ? null : workingDir, ref si, out PROCESS_INFORMATION pi))
            {
                error = $"CreateProcessW failed: {new Win32Exception(Marshal.GetLastWin32Error()).Message}";
                return false;
            }

            try
            {
                pid = pi.dwProcessId;
                if (!InjectDll(pi.dwProcessId, dllPath, out error))
                {
                    try { Process.GetProcessById(pi.dwProcessId).Kill(); } catch { }
                    return false;
                }
                if (ResumeThread(pi.hThread) == 0xFFFFFFFF)
                {
                    error = $"ResumeThread failed: {new Win32Exception(Marshal.GetLastWin32Error()).Message}";
                    return false;
                }
                return true;
            }
            finally
            {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }
}
