namespace Floppynet.Tests;

internal sealed class CheckFailed(string message) : Exception(message);

internal static class Check
{
    public static int Passed { get; private set; }
    public static List<string> Failures { get; } = new();

    public static void Section(string name) => Console.WriteLine($"\n{name}");

    public static void Run(string name, Action body)
    {
        try
        {
            body();
            Passed++;
            Console.WriteLine($"  ok    {name}");
        }
        catch (Exception e)
        {
            Failures.Add(name);
            Console.WriteLine($"  FAIL  {name}");
            Console.WriteLine($"        {e.GetType().Name}: {e.Message}");
        }
    }

    public static void True(bool condition, string what)
    {
        if (!condition) throw new CheckFailed($"expected: {what}");
    }

    public static void Equal<T>(T expected, T actual, string what = "value")
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new CheckFailed($"{what}: expected {expected}, got {actual}");
    }

    public static void Bytes(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string what = "bytes")
    {
        if (!expected.SequenceEqual(actual))
            throw new CheckFailed($"{what} differ ({expected.Length} vs {actual.Length} bytes)");
    }

    /// <summary>The action must throw a FloppynetException with exactly this error.</summary>
    public static FloppynetException Throws(DiskError error, Action action)
    {
        try
        {
            action();
        }
        catch (FloppynetException e)
        {
            if (e.Error != error)
                throw new CheckFailed($"expected {error}, got {e.Error}: {e.Message}");
            return e;
        }
        throw new CheckFailed($"expected {error}, but nothing was thrown");
    }

    /// <summary>The action must throw a FloppynetException of any kind, and nothing else.</summary>
    public static FloppynetException Rejects(Action action, string context = "")
    {
        try
        {
            action();
        }
        catch (FloppynetException e)
        {
            return e;
        }
        catch (Exception e)
        {
            throw new CheckFailed($"{context}: leaked {e.GetType().Name}: {e.Message}");
        }
        throw new CheckFailed($"{context}: was accepted");
    }
}
