// A .NET fixture: prints its arguments and exits with a code of its own, like the C ones.
using System;

static class Hello
{
    static int Main(string[] args)
    {
        Console.WriteLine("hello from .NET");
        foreach (var a in args)
        {
            Console.WriteLine("arg: " + a);
        }
        return 7;
    }
}
