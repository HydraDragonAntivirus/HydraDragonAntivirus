/*
 * Mega Dumper - console entry point. The GUI is gone; the dump engine is
 * Dumper.cs, shared with MegaDumper.dll.
 */

using System;
using System.IO;

namespace Mega_Dumper
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            if (args == null || args.Length == 0)
            {
                PrintUsage();
                return 2;
            }
            return RunCli(args);
        }

        /// <summary>
        /// Main CLI logic. Returns exit codes: 0=ok, 1=error, 2=bad usage
        /// </summary>
        private static int RunCli(string[] args)
        {
            try
            {
                // Parsed options
                uint pid = 0;
                string outputPath = null;
                bool waitForKey = false; // --wait to pause at the end so user can read messages
                bool restoreFilename = true;
                string injectDll = null;
                string launchExe = null;
                string launchArgs = null;
                string launchCwd = null;

                // Simple parsing loop
                for (int i = 0; i < args.Length; i++)
                {
                    var token = args[i];
                    switch (token.ToLowerInvariant())
                    {
                        case "--help":
                        case "-h":
                        case "/?":
                            PrintUsage();
                            return 0;

                        case "--pid":
                            if (i + 1 < args.Length && uint.TryParse(args[++i], out pid))
                            {
                                // parsed
                            }
                            else
                            {
                                Console.Error.WriteLine("Error: --pid requires a valid integer process ID.");
                                PrintUsage();
                                return 2;
                            }
                            break;

                        case "--output":
                            if (i + 1 < args.Length)
                            {
                                outputPath = args[++i];
                            }
                            else
                            {
                                Console.Error.WriteLine("Error: --output requires a target directory path.");
                                PrintUsage();
                                return 2;
                            }
                            break;

                        case "--inject":
                            if (i + 1 < args.Length)
                            {
                                injectDll = args[++i];
                            }
                            else
                            {
                                Console.Error.WriteLine("Error: --inject requires a DLL path.");
                                PrintUsage();
                                return 2;
                            }
                            break;

                        case "--launch":
                            if (i + 1 < args.Length)
                            {
                                launchExe = args[++i];
                            }
                            else
                            {
                                Console.Error.WriteLine("Error: --launch requires an executable path.");
                                PrintUsage();
                                return 2;
                            }
                            break;

                        case "--args":
                            if (i + 1 < args.Length)
                            {
                                launchArgs = args[++i];
                            }
                            else
                            {
                                Console.Error.WriteLine("Error: --args requires a command line string.");
                                PrintUsage();
                                return 2;
                            }
                            break;

                        case "--cwd":
                            if (i + 1 < args.Length)
                            {
                                launchCwd = args[++i];
                            }
                            else
                            {
                                Console.Error.WriteLine("Error: --cwd requires a directory path.");
                                PrintUsage();
                                return 2;
                            }
                            break;

                        case "--wait":
                            waitForKey = true;
                            break;

                        case "--no-restore-filename":
                            restoreFilename = false;
                            break;

                        default:
                            Console.Error.WriteLine($"Error: Unknown argument '{token}'");
                            PrintUsage();
                            return 2;
                    }
                }

                var logic = new Dumper();
                logic.EnableDebuggerPrivileges();

                if (!string.IsNullOrEmpty(injectDll) && !string.IsNullOrEmpty(launchExe))
                {
                    if (Injector.LaunchAndInject(launchExe, launchArgs, injectDll, launchCwd, out int injectedPid, out string injectError))
                    {
                        Console.WriteLine($"Launched {launchExe} (PID={injectedPid}) and injected {Path.GetFullPath(injectDll)}");
                        return 0;
                    }
                    Console.Error.WriteLine($"Inject failed: {injectError}");
                    return 1;
                }

                if (!string.IsNullOrEmpty(injectDll) && pid > 0)
                {
                    if (Injector.InjectDll((int)pid, injectDll, out string injectError))
                    {
                        Console.WriteLine($"Injected {Path.GetFullPath(injectDll)} into PID={pid}");
                        return 0;
                    }
                    Console.Error.WriteLine($"Inject failed: {injectError}");
                    return 1;
                }

                // Dumping a process: require both pid and output path
                if (pid > 0 && !string.IsNullOrWhiteSpace(outputPath))
                {
                    try
                    {
                        string fullOut = Path.GetFullPath(outputPath);
                        Console.WriteLine($"Attempting to dump process PID={pid} into directory: '{fullOut}'...");

                        // Create directory if it doesn't exist
                        try
                        {
                            Directory.CreateDirectory(fullOut);
                        }
                        catch (Exception dirEx)
                        {
                            Console.Error.WriteLine($"Failed to create output directory: {dirEx.Message}");
                            if (waitForKey) { Console.WriteLine("Press any key to exit..."); Console.ReadKey(true); }
                            return 1;
                        }

                        string result = logic.DumpProcessByIdCli(pid, fullOut, restoreFilename);
                        Console.WriteLine($"Result: {result}");
                        if (waitForKey) { Console.WriteLine("Press any key to exit..."); Console.ReadKey(true); }
                        return 0;
                    }
                    catch (Exception ex)
                    {
                        Console.Error.WriteLine($"Dump failed: {ex}");
                        if (waitForKey) { Console.WriteLine("Press any key to exit..."); Console.ReadKey(true); }
                        return 1;
                    }
                }

                // If we reach here the argument combination was invalid
                Console.Error.WriteLine("Error: Missing required arguments. Provide --pid and --output.");
                PrintUsage();
                if (waitForKey) { Console.WriteLine("Press any key to exit..."); Console.ReadKey(true); }
                return 2;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Unhandled exception: {ex}");
                Console.Error.WriteLine("Exiting with error.");
                return 1;
            }
        }

        private static void PrintUsage()
        {
            Console.WriteLine();
            Console.WriteLine("===========================");
            Console.WriteLine("  Mega Dumper CLI Usage");
            Console.WriteLine("===========================");
            Console.WriteLine();
            Console.WriteLine("To dump a process by its PID:");
            Console.WriteLine("  MegaDumper.exe --pid <ProcessID> --output <TargetDirectoryPath> [--no-restore-filename] [--wait]");
            Console.WriteLine();
            Console.WriteLine("To inject a DLL into a running process:");
            Console.WriteLine("  MegaDumper.exe --pid <ProcessID> --inject <DllPath>");
            Console.WriteLine();
            Console.WriteLine("To launch a process suspended and inject a DLL before it runs:");
            Console.WriteLine("  MegaDumper.exe --launch <ExePath> --inject <DllPath> [--args \"<arguments>\"] [--cwd <Directory>]");
            Console.WriteLine();
            Console.WriteLine("Options:");
            Console.WriteLine("  --no-restore-filename    Keep rawdump_*/vdump_* filenames and skip sorted filename restoration");
            Console.WriteLine("  --wait    Pause and wait for a keypress before the program exits (helpful when double-clicking the exe)");
            Console.WriteLine("  --help    Show this help message");
            Console.WriteLine();
        }
    }
}
