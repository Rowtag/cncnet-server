using CnCNetServer.Security;

namespace CnCNetServer.Tests;

/// <summary>
/// Audit 02.12.2026, CN-1: the limiter behind ping and STUN answers, with a controlled clock.
/// </summary>
public class PingRateLimiterTests
{
    [Fact]
    public void One_address_is_still_limited_to_its_own_share()
    {
        var limiter = new PingRateLimiter(60, () => 0);

        for (var i = 0; i < 20; i++)
            Assert.True(limiter.TryAcquire(0x01020304, maxPerAddress: 20, maxGlobal: 5000));

        Assert.False(limiter.TryAcquire(0x01020304, maxPerAddress: 20, maxGlobal: 5000));
        Assert.True(limiter.TryAcquire(0x01020305, maxPerAddress: 20, maxGlobal: 5000));
    }

    [Fact]
    public void Budget_is_bounded_refills_with_time_and_the_table_stays_small()
    {
        long now = 0;
        var limiter = new PingRateLimiter(60, () => now);

        // A flood of distinct addresses within one instant gets exactly the budget.
        var answered = 0;
        for (uint address = 1; address <= 20000; address++)
        {
            if (limiter.TryAcquire(address, maxPerAddress: 20, maxGlobal: 5000))
                answered++;
        }

        Assert.Equal(5000, answered);
        Assert.Equal(5000, limiter.TrackedAddresses);
        Assert.False(limiter.TryAcquire(0xC0000001, 20, 5000));

        // One second later 1/60 of the budget is back - no waiting for entries to age out.
        now += 1000;
        answered = 0;
        for (uint address = 30000; address < 31000; address++)
        {
            if (limiter.TryAcquire(address, 20, 5000))
                answered++;
        }

        Assert.InRange(answered, 82, 84);

        // A new window forgets the addresses; memory does not grow with the number of sources seen.
        now += 60_000;
        Assert.True(limiter.TryAcquire(0xC0000002, 20, 5000));
        Assert.Equal(1, limiter.TrackedAddresses);
    }

    [Fact]
    public void An_address_over_its_limit_does_not_use_up_the_budget_of_others()
    {
        var limiter = new PingRateLimiter(60, () => 0);

        for (var i = 0; i < 1000; i++)
            limiter.TryAcquire(0x0A000001, maxPerAddress: 5, maxGlobal: 10);

        // 5 answers went to the noisy address, 5 are left for the rest.
        var answered = 0;
        for (uint address = 100; address < 200; address++)
        {
            if (limiter.TryAcquire(address, 5, 10))
                answered++;
        }

        Assert.Equal(5, answered);
    }
}
