namespace VoidDns.Tests;

public class OptionsTests
{
    [Fact]
    public void FlagsWinOverEnvironmentWhichWinsOverDefaults()
    {
        var options = Options.Parse(
            ["-dns-addr", ":53", "--data-dir=/var/lib/void"],
            key => key switch { "VOID_HTTP_ADDR" => " :8053 ", "VOID_DNS_ADDR" => ":1", _ => null });
        Assert.Equal(new Options(":53", ":8053", "/var/lib/void"), options);
        Assert.Equal(new Options(":5300", ":8080", "./data"), Options.Parse([], _ => ""));
        Assert.Null(Options.Parse(["-h"], _ => null));
    }

    [Theory]
    [InlineData("-nope")]
    [InlineData("-dns-addr")]
    [InlineData("extra")]
    public void RejectsBadArguments(string arg) =>
        Assert.Throws<FormatException>(() => Options.Parse([arg], _ => null));
}
