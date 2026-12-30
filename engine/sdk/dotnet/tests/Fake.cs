using System.Text.Json.Nodes;
using StateLoop.Client;

/// <summary>Fake engine subprocess used to simulate rare failure modes; invokes this same test assembly.</summary>
static class Fake
{
    public static Engine Start(string mode, string folder) =>
        new(Path.Combine(folder, "x.db"), Path.Combine(folder, "x.json"), Environment.ProcessPath, TimeSpan.FromSeconds(20)) { Files = [typeof(Fake).Assembly.Location, "fake", mode, folder] };

    public static int Engine(string mode, string folder)
    {
        while (Console.ReadLine() is { } line)
        {
            var id = (string)JsonNode.Parse(line)!["req"]!["id"]!;
            File.AppendAllLines(Path.Combine(folder, "ids"), [id]);
            var reply = $$$"""{"v":1,"id":"{{{id}}}","ok":true,"result":{}}""";
            switch (mode)
            {
                case "noisy":
                    for (var i = 0; i < 10_000; i++) Console.Error.WriteLine(new string('x', 100));
                    break;
                case "half" when File.ReadAllLines(Path.Combine(folder, "ids")).Length == 1:
                    Console.Write(reply[..20]);
                    return 1;
                case "silent":
                    continue;
                case "die":
                    Console.Error.WriteLine("last line");
                    return 1;
            }
            Console.Write(reply + "\n");
        }
        return 0;
    }
}
