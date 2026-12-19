namespace MorphNet.Tests.CryptoCoreTests;

public sealed class ReplayWindowTests
{
    [Fact]
    public void NewPacketsAreAccepted()
    {
        var win = new ReplayWindow();

        // пакет 0 запрещен
        Assert.False(win.Check(0));

        // 5 и 3 новые пакеты, должны быть приняты
        Assert.True(win.Check(5));
        win.Mark(5);

        Assert.True(win.Check(3));
        win.Mark(3);

        // пакеты 3 и 5 уже были приняты, должны быть отклонены
        Assert.False(win.Check(3));
        Assert.False(win.Check(5));

        // пакет 4 новый, должен быть принят запоздавший пакет
        Assert.True(win.Check(4));
        win.Mark(4);
        Assert.False(win.Check(4));
    }
    [Fact]
    public void OldPacketsAreRejected()
    {
        var win = new ReplayWindow();

        win.Mark(1);
        win.Mark(100); //больше 64, старые пакеты должны быть отклонены

        //пакет 10 слишком старый, должен быть отклонен
        Assert.False(win.Check(10));

        //пакет 99 новый, должен быть принят
        Assert.True(win.Check(99));

    }
}
