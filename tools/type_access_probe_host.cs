// Synthetic file-access observation driver. Compiler-produced objects are never executed.
// Build against an explicitly selected local Microsoft tracking SDK; not an app endpoint.
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using BuildXL.Processes;
using BuildXL.Utilities.Core;
using BuildXL.Utilities.Instrumentation.Common;

public sealed class TypeAccessProbeStorage : ISandboxedProcessFileStorage
{
    readonly string root;
    public TypeAccessProbeStorage(string path) { root = path; }
    public string GetFileName(SandboxedProcessFile file) { return Path.Combine(root, "observer-" + file + ".txt"); }
}
public static class TypeAccessProbeHost
{
    static string sdk;
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr LoadLibraryW(string path);
    static Assembly Resolve(object sender, ResolveEventArgs args)
    {
        string name = new AssemblyName(args.Name).Name;
        if (name.IndexOfAny(new char[] {'/', '\\', ':'}) >= 0) return null;
        string file = Path.Combine(sdk, name + ".dll");
        return File.Exists(file) ? Assembly.LoadFrom(file) : null;
    }
    static string Text(Dictionary<string, object> request, string name)
    {
        object value;
        if (!request.TryGetValue(name, out value) || !(value is string)) throw new ArgumentException("Missing string " + name);
        return (string)value;
    }
    static bool Within(string path, string root)
    {
        return Path.GetFullPath(path).StartsWith(Path.GetFullPath(root).TrimEnd('\\', '/') + Path.DirectorySeparatorChar,
                                                StringComparison.OrdinalIgnoreCase);
    }
    public static int Main(string[] args)
    {
        try
        {
            if (args.Length != 1 || new FileInfo(args[0]).Length > 1024 * 1024) throw new ArgumentException("One bounded request file is required");
            var serializer = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024, RecursionLimit = 32 };
            var request = serializer.Deserialize<Dictionary<string, object>>(File.ReadAllText(args[0], Encoding.UTF8));
            sdk = Path.GetFullPath(Text(request, "sdk"));
            AppDomain.CurrentDomain.AssemblyResolve += Resolve;
            string native = Path.Combine(sdk, "x64", "BuildXLNatives.dll");
            if (LoadLibraryW(native) == IntPtr.Zero) throw new InvalidOperationException("Tracking host native load failed: " + Marshal.GetLastWin32Error());
            return Run(request, serializer);
        }
        catch (Exception error) { Console.Error.WriteLine(error); return 1; }
    }
    [MethodImpl(MethodImplOptions.NoInlining)]
    static int Run(Dictionary<string, object> request, JavaScriptSerializer serializer)
    {
        string cwd = Path.GetFullPath(Text(request, "cwd")), output = Path.GetFullPath(Text(request, "out"));
        string program = Path.GetFullPath(Text(request, "compiler")), temporary = Path.GetFullPath(Text(request, "temp"));
        string resultPath = Path.GetFullPath(Text(request, "result"));
        if (!File.Exists(Path.Combine(cwd, ".diffzilla-type-access-probe")) ||
            !Within(output, cwd) || !Within(temporary, cwd) || !Within(resultPath, cwd) || Within(program, cwd))
            throw new ArgumentException("Use a new source-generated probe directory and an external tool executable");
        var environment = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables()) environment[(string)entry.Key] = (string)entry.Value;
        foreach (string key in new string[] {"CL", "_CL_", "LINK", "_LINK_", "INCLUDE", "LIB", "LIBPATH"}) environment.Remove(key);
        var bins = ((IEnumerable)request["bin_dirs"]).Cast<object>().Select(value => (string)value).ToArray();
        environment["PATH"] = String.Join(";", bins) + ";" + Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32");
        environment["TEMP"] = temporary; environment["TMP"] = temporary;
        string counterControl = Text(request, "counter_control");
        if (counterControl != "normal" && counterControl != "none" && counterControl != "lost-message") throw new ArgumentException("Invalid counter control");
        var paths = new PathTable(false);
        var manifest = new FileAccessManifest(paths) {
            ReportFileAccesses = true, MonitorChildProcesses = true, MonitorNtCreateFile = true,
            MonitorZwCreateOpenQueryFile = true, ReportProcessArgs = true, LogProcessData = true,
            LogProcessDetouringStatus = true, HardExitOnErrorInDetours = true, CheckDetoursMessageCount = true,
            ExplicitlyReportDirectoryProbes = true, PreserveFileSharingBehaviour = true,
            NormalizeReadTimestamps = false, IgnorePreloadedDlls = false, IgnoreFullReparsePointResolving = false,
            IgnoreGetFinalPathNameByHandle = false, IgnoreDeviceIoControlGetReparsePoint = false,
            FailUnexpectedFileAccesses = false, PipId = 12345
        };
        try
        {
            string semaphoreError;
            if (counterControl != "none" && !manifest.SetMessageCountSemaphore("diffzilla-access-" + Guid.NewGuid().ToString("N"), out semaphoreError))
                throw new InvalidOperationException("Message confirmation setup failed: " + semaphoreError);
            bool counters = manifest.MessageCountSemaphore != null && manifest.MessageSentCountSemaphore != null;
            manifest.AddScope(AbsolutePath.Invalid, FileAccessPolicy.MaskAll,
                FileAccessPolicy.AllowAll | FileAccessPolicy.ReportAccess | FileAccessPolicy.ReportDirectoryEnumerationAccess);
            var info = new SandboxedProcessInfo(paths, new TypeAccessProbeStorage(output), program, manifest, false,
                new LoggingContext("diffzilla-type-access-probe", "", null), createJobObjectForCurrentProcess: false) {
                Arguments = Text(request, "arguments"), WorkingDirectory = cwd,
                EnvironmentVariables = BuildParameters.GetFactory(null).PopulateFromDictionary(environment),
                Timeout = TimeSpan.FromSeconds(30), NestedProcessTerminationTimeout = TimeSpan.FromSeconds(3),
                MaxLengthInMemory = 1024 * 1024, PipDescription = "Source-generated compiler access probe",
                PipSemiStableHash = 12345, SandboxKind = SandboxKind.WinDetours,
                DetoursFailureFile = Path.Combine(output, "detours-failure.txt")
            };
            using (ISandboxedProcess process = SandboxedProcessFactory.StartAsync(info, false).GetAwaiter().GetResult())
            {
                SandboxedProcessResult result = process.GetResultAsync().GetAwaiter().GetResult();
                if (result.FileAccesses == null || result.FileAccesses.Count > 20000) throw new InvalidOperationException("Missing/excessive access records");
                int pending = process.GetLastMessageCount();
                int confirmed;
                if (counterControl == "lost-message")
                {
                    int initial = process.GetLastConfirmedMessageCount();
                    int extra = initial < 0 ? -initial + 1 : 1;
                    if (extra > 20000) throw new InvalidOperationException("Counter control budget exceeded");
                    for (int n = 0; n < extra; ++n) manifest.MessageSentCountSemaphore.Release();
                    confirmed = process.GetLastConfirmedMessageCount();
                }
                else confirmed = process.GetLastConfirmedMessageCount();
                var accesses = new List<Dictionary<string, object>>();
                int retained = 0;
                foreach (ReportedFileAccess access in result.FileAccesses)
                {
                    string path = access.GetPath(paths);
                    retained += 512 + path.Length * 4 + (access.EnumeratePattern == null ? 0 : access.EnumeratePattern.Length * 4);
                    if (retained > 4 * 1024 * 1024) throw new InvalidOperationException("Access observation budget exceeded");
                    accesses.Add(new Dictionary<string, object> {
                        {"path", path}, {"operation", access.Operation.ToString()}, {"requested", access.RequestedAccess.ToString()},
                        {"error", access.Error}, {"status", access.Status.ToString()}, {"pattern", access.EnumeratePattern},
                        {"process", access.Process.ProcessId}
                    });
                }
                int survivors = result.SurvivingChildProcesses == null ? 0 : result.SurvivingChildProcesses.Count();
                bool transport = counters && Object.ReferenceEquals(manifest, info.FileAccessManifest) && pending == 0 && confirmed == 0 &&
                    !result.Killed && !result.TimedOut && !result.HasDetoursInjectionFailures && result.MessageProcessingFailure == null && survivors == 0;
                var observed = new Dictionary<string, object> {
                    {"schema", 1}, {"exit", result.ExitCode}, {"timed_out", result.TimedOut}, {"killed", result.Killed},
                    {"injection_failed", result.HasDetoursInjectionFailures}, {"message_failure", result.MessageProcessingFailure == null ? null : result.MessageProcessingFailure.ToString()},
                    {"messages", pending}, {"confirmed", confirmed}, {"semaphore", counters}, {"surviving_children", survivors},
                    {"transport_confirmed", transport}, {"counter_control", counterControl},
                    {"dependency_coverage_established", false}, {"compiler_support_coverage_established", false},
                    {"stdout", result.StandardOutput.ReadValueAsync().GetAwaiter().GetResult()},
                    {"stderr", result.StandardError.ReadValueAsync().GetAwaiter().GetResult()}, {"accesses", accesses},
                    {"processes", result.Processes.Select(child => new Dictionary<string, object> {{"path", child.Path}, {"pid", child.ProcessId}}).ToArray()}
                };
                string json = serializer.Serialize(observed);
                File.WriteAllText(resultPath, json, new UTF8Encoding(false));
                Console.WriteLine("exit=" + result.ExitCode + " accesses=" + accesses.Count + " confirmation=" + pending + "/" + confirmed);
            }
        }
        finally { manifest.UnsetMessageCountSemaphore(); }
        return 0;
    }
}
