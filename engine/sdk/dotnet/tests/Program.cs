// Run with: dotnet run --project tests [filter] (set STATE_LOOP_ENGINE to the engine binary).
// Zero-dependency test runner: each [Test] method runs against a fresh ledger.
using System.Diagnostics;
using System.Reflection;
using System.Text;

Console.OutputEncoding = new UTF8Encoding(false);
if (args is ["fake", ..]) return Fake.Engine(args[1], args[2]);
if (args is ["ctrl-c"]) return await CtrlC.Child();

var (passed, failed) = (0, 0);
foreach (var method in Assembly.GetExecutingAssembly().GetTypes().SelectMany(type => type.GetMethods()).Where(method => method.IsDefined(typeof(TestAttribute))))
{
    if (args.Length > 0 && !method.Name.Contains(args[0], StringComparison.OrdinalIgnoreCase)) continue;
    var clock = Stopwatch.StartNew();
    try
    {
        await using var test = (Case)Activator.CreateInstance(method.DeclaringType!)!;
        await ((Task)method.Invoke(test, null)!).WaitAsync(TimeSpan.FromSeconds(60));
        passed++;
        Console.WriteLine($"✓ {method.Name} ({clock.ElapsedMilliseconds}ms)");
    }
    catch (Exception error)
    {
        failed++;
        Console.WriteLine($"✗ {method.Name}\n{error}");
    }
}
Console.WriteLine($"{passed} passed, {failed} failed");
return failed > 0 || passed == 0 ? 1 : 0;

[AttributeUsage(AttributeTargets.Method)]
sealed class TestAttribute : Attribute;
