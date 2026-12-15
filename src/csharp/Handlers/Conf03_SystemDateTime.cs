using System.Globalization;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// フェーズ 2 ユニット conf-03（System 日時・時間間隔・暦）の .NET 11 (Original) 側ハンドラです。
/// </summary>
public sealed partial class Conf03_SystemDateTime : IHandlerModule
{
    private const long NanosPerTick = 100L;

    public void Register(HandlerRegistry registry)
    {
        // TimeSpan
        registry.Register("System.TimeSpan.FromUnit", HandleTimeSpanFromUnit);
        registry.Register("System.TimeSpan.FromNanos", HandleTimeSpanFromNanos);
        registry.Register("System.TimeSpan.Arithmetic", HandleTimeSpanArithmetic);
        registry.Register("System.TimeSpan.SaturationEdge", HandleTimeSpanSaturationEdge);
        registry.Register("System.TimeSpan.TryParse", HandleTimeSpanTryParse);
        registry.Register("System.TimeSpan.Display", HandleTimeSpanDisplay);

        // UtcDateTime
        registry.Register("System.UtcDateTime.FromUnix", HandleUtcFromUnix);
        registry.Register("System.UtcDateTime.FromYmdHmsNano", HandleUtcFromYmdHmsNano);
        registry.Register("System.UtcDateTime.Arithmetic", HandleUtcArithmetic);
        registry.Register("System.UtcDateTime.OverflowEdge", HandleUtcOverflowEdge);
        registry.Register("System.UtcDateTime.Iso8601", HandleUtcIso8601);
        registry.Register("System.UtcDateTime.HttpDate", HandleUtcHttpDate);
        registry.Register("System.UtcDateTime.IsLeapYear", HandleUtcIsLeapYear);
        registry.Register("System.UtcDateTime.ToOffsetAndNow", HandleUtcToOffsetAndNow);

        // OffsetDateTime
        registry.Register("System.OffsetDateTime.FromUtcAndComponents", HandleOffsetFromUtc);
        registry.Register("System.OffsetDateTime.FromYmdHmsOffset", HandleOffsetFromYmdHms);
        registry.Register("System.OffsetDateTime.CompareAndWithOffset", HandleOffsetCompareAndWithOffset);
        registry.Register("System.OffsetDateTime.Iso8601", HandleOffsetIso8601);
        registry.Register("System.OffsetDateTime.Arithmetic", HandleOffsetArithmetic);
        registry.Register("System.OffsetDateTime.LocalOffset", HandleLocalOffset);

        // DateOnly
        registry.Register("System.DateOnly.FromYmdAndInspect", HandleDateOnlyFromYmd);
        registry.Register("System.DateOnly.DaysInMonth", HandleDateOnlyDaysInMonth);
        registry.Register("System.DateOnly.Add", HandleDateOnlyAdd);
        registry.Register("System.DateOnly.DaysSince", HandleDateOnlyDaysSince);
        registry.Register("System.DateOnly.EpochAndDefault", HandleDateOnlyEpochAndDefault);
        registry.Register("System.DateOnly.TryParse", HandleDateOnlyTryParse);
        registry.Register("System.DateOnly.AndTime", HandleDateOnlyAndTime);

        // TimeOnly
        registry.Register("System.TimeOnly.FromHmsAndInspect", HandleTimeOnlyFromHms);
        registry.Register("System.TimeOnly.AddWrappingAndElapsed", HandleTimeOnlyAddAndElapsed);
        registry.Register("System.TimeOnly.Iso8601AndParse", HandleTimeOnlyIso8601AndParse);

        // DayOfWeek
        registry.Register("System.DayOfWeek.Inspect", HandleDayOfWeekInspect);
    }

    private static long NanosToTicksExact(Int128 nanos)
    {
        if (nanos % NanosPerTick != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(nanos), "100 ナノ秒単位で割り切れない値は .NET TimeSpan で表現できません");
        }
        return checked((long)(nanos / NanosPerTick));
    }

    private static Int128 TicksToNanos(long ticks) => (Int128)ticks * NanosPerTick;

    private static long UtcTicksToUnixMillisFloor(long ticks)
    {
        long rel = ticks - DateTime.UnixEpoch.Ticks;
        long q = rel / TimeSpan.TicksPerMillisecond;
        long r = rel % TimeSpan.TicksPerMillisecond;
        if (r < 0)
        {
            q--;
        }
        return q;
    }

    private static long UtcTicksToUnixSecsFloor(long ticks)
    {
        long rel = ticks - DateTime.UnixEpoch.Ticks;
        long q = rel / TimeSpan.TicksPerSecond;
        long r = rel % TimeSpan.TicksPerSecond;
        if (r < 0)
        {
            q--;
        }
        return q;
    }

    private static uint UtcTicksToSubsecNanos(long ticks)
    {
        long rel = ticks - DateTime.UnixEpoch.Ticks;
        long r = rel % TimeSpan.TicksPerSecond;
        if (r < 0)
        {
            r += TimeSpan.TicksPerSecond;
        }
        return (uint)(r * NanosPerTick);
    }

    private static RpcOutcome HandleTimeSpanFromUnit(BinaryPayloadReader reader)
    {
        byte unitKind = reader.ReadU8();
        long value = reader.ReadI64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            TimeSpan ts = unitKind switch
            {
                0 => TimeSpan.FromTicks(checked(value * 10L)),
                1 => TimeSpan.FromTicks(checked(value * TimeSpan.TicksPerMillisecond)),
                2 => TimeSpan.FromTicks(checked(value * TimeSpan.TicksPerSecond)),
                3 => TimeSpan.FromTicks(checked(value * TimeSpan.TicksPerMinute)),
                4 => TimeSpan.FromTicks(checked(value * TimeSpan.TicksPerHour)),
                5 => TimeSpan.FromTicks(checked(value * TimeSpan.TicksPerDay)),
                _ => throw new ArgumentOutOfRangeException(nameof(unitKind))
            };

            return RpcOutcome.Ok(w =>
            {
                w.WriteI64(ts.Ticks / 10L);
                w.WriteI64(ts.Ticks / TimeSpan.TicksPerMillisecond);
                w.WriteI64(ts.Ticks / TimeSpan.TicksPerSecond);
                w.WriteF64(ts.TotalSeconds);
                w.WriteF64(ts.TotalMinutes);
                w.WriteF64(ts.TotalHours);
                w.WriteF64(ts.TotalDays);
            });
        });
    }

    private static RpcOutcome HandleTimeSpanFromNanos(BinaryPayloadReader reader)
    {
        Int128 nanos = reader.ReadI128();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            TimeSpan ts = TimeSpan.FromTicks(NanosToTicksExact(nanos));
            return RpcOutcome.Ok(w =>
            {
                w.WriteI128(TicksToNanos(ts.Ticks));
                w.WriteI64(ts.Days);
                w.WriteI32(ts.Hours);
                w.WriteI32(ts.Minutes);
                w.WriteI32(ts.Seconds);
                w.WriteI32(ts.Milliseconds);
                w.WriteI32(ts.Microseconds);
                w.WriteI32(ts.Nanoseconds);
                w.WriteBool(ts < TimeSpan.Zero);
            });
        });
    }

    private static RpcOutcome HandleTimeSpanArithmetic(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        Int128 aNanos = reader.ReadI128();
        Int128 bNanos = reader.ReadI128();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            TimeSpan a = TimeSpan.FromTicks(NanosToTicksExact(aNanos));
            TimeSpan b = TimeSpan.FromTicks(NanosToTicksExact(bNanos));

            Int128 resNanos = 0;
            int cmpVal = 0;
            switch (op)
            {
                case 0:
                    resNanos = TicksToNanos((a + b).Ticks);
                    break;
                case 1:
                    resNanos = TicksToNanos((a - b).Ticks);
                    break;
                case 2:
                    resNanos = TicksToNanos((-a).Ticks);
                    break;
                case 3:
                    resNanos = TicksToNanos(a.Duration().Ticks);
                    break;
                case 4:
                    cmpVal = a.CompareTo(b) switch
                    {
                        < 0 => -1,
                        > 0 => 1,
                        0 => 0
                    };
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(op));
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteI128(resNanos);
                w.WriteI32(cmpVal);
            });
        });
    }

    private static RpcOutcome HandleTimeSpanSaturationEdge(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            TimeSpan res = op switch
            {
                0 => TimeSpan.MaxValue + TimeSpan.FromTicks(1),
                1 => TimeSpan.MinValue - TimeSpan.FromTicks(1),
                2 => -TimeSpan.MinValue,
                3 => TimeSpan.MinValue.Duration(),
                4 => TimeSpan.MaxValue + TimeSpan.MaxValue,
                _ => throw new ArgumentOutOfRangeException(nameof(op))
            };
            return RpcOutcome.Ok(w => w.WriteI128(TicksToNanos(res.Ticks)));
        });
    }

    private static RpcOutcome HandleTimeSpanTryParse(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (!TimeSpan.TryParse(text, CultureInfo.InvariantCulture, out TimeSpan ts))
            {
                return RpcOutcome.ExpectedError("TimeSpan パース失敗");
            }
            return RpcOutcome.Ok(w => w.WriteI128(TicksToNanos(ts.Ticks)));
        });
    }

    private static RpcOutcome HandleTimeSpanDisplay(BinaryPayloadReader reader)
    {
        Int128 nanos = reader.ReadI128();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            TimeSpan ts = TimeSpan.FromTicks(NanosToTicksExact(nanos));
            return RpcOutcome.Ok(w => w.WriteString(ts.ToString("c", CultureInfo.InvariantCulture)));
        });
    }

    private static RpcOutcome HandleUtcFromUnix(BinaryPayloadReader reader)
    {
        byte kind = reader.ReadU8();
        Int128 value = reader.ReadI128();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            DateTime dt = kind switch
            {
                0 => DateTimeOffset.FromUnixTimeSeconds(checked((long)value)).UtcDateTime,
                1 => DateTimeOffset.FromUnixTimeMilliseconds(checked((long)value)).UtcDateTime,
                2 => new DateTime(checked(DateTime.UnixEpoch.Ticks + NanosToTicksExact(value)), DateTimeKind.Utc),
                _ => throw new ArgumentOutOfRangeException(nameof(kind))
            };

            return WriteUtcInspection(dt);
        });
    }

    private static RpcOutcome HandleUtcFromYmdHmsNano(BinaryPayloadReader reader)
    {
        int year = reader.ReadI32();
        byte month = reader.ReadU8();
        byte day = reader.ReadU8();
        byte hour = reader.ReadU8();
        byte minute = reader.ReadU8();
        byte second = reader.ReadU8();
        uint nano = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (nano >= 1_000_000_000 || nano % NanosPerTick != 0)
            {
                throw new ArgumentOutOfRangeException(nameof(nano));
            }
            var baseDt = new DateTime(year, month, day, hour, minute, second, DateTimeKind.Utc);
            var dt = baseDt.AddTicks(nano / NanosPerTick);
            return RpcOutcome.Ok(w =>
            {
                w.WriteI64(UtcTicksToUnixSecsFloor(dt.Ticks));
                w.WriteI64(UtcTicksToUnixMillisFloor(dt.Ticks));
                w.WriteI128(TicksToNanos(dt.Ticks - DateTime.UnixEpoch.Ticks));
                w.WriteU32(UtcTicksToSubsecNanos(dt.Ticks));
                w.WriteU16((ushort)(UtcTicksToSubsecNanos(dt.Ticks) / 1_000_000U));
                w.WriteU8((byte)dt.DayOfWeek);
                w.WriteU16((ushort)dt.DayOfYear);
            });
        });
    }

    private static RpcOutcome WriteUtcInspection(DateTime dt)
    {
        uint subsecNanos = UtcTicksToSubsecNanos(dt.Ticks);
        return RpcOutcome.Ok(w =>
        {
            w.WriteI64(UtcTicksToUnixSecsFloor(dt.Ticks));
            w.WriteI64(UtcTicksToUnixMillisFloor(dt.Ticks));
            w.WriteI128(TicksToNanos(dt.Ticks - DateTime.UnixEpoch.Ticks));
            w.WriteU32(subsecNanos);
            w.WriteU16((ushort)(subsecNanos / 1_000_000U));
            w.WriteI32(dt.Year);
            w.WriteU8((byte)dt.Month);
            w.WriteU8((byte)dt.Day);
            w.WriteU8((byte)dt.Hour);
            w.WriteU8((byte)dt.Minute);
            w.WriteU8((byte)dt.Second);
            w.WriteU8((byte)dt.DayOfWeek);
            w.WriteU16((ushort)dt.DayOfYear);
        });
    }

    private static RpcOutcome HandleUtcArithmetic(BinaryPayloadReader reader)
    {
        long baseMillis = reader.ReadI64();
        byte op = reader.ReadU8();
        long arg = reader.ReadI64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            DateTime dt = DateTimeOffset.FromUnixTimeMilliseconds(baseMillis).UtcDateTime;
            if (op == 7)
            {
                DateTime other = DateTimeOffset.FromUnixTimeMilliseconds(arg).UtcDateTime;
                long diffMillis = (dt - other).Ticks / TimeSpan.TicksPerMillisecond;
                return RpcOutcome.Ok(w =>
                {
                    w.WriteI64(0);
                    w.WriteI64(diffMillis);
                    w.WriteI32(0);
                    w.WriteU8(0);
                    w.WriteU8(0);
                    w.WriteU8(0);
                    w.WriteU8(0);
                    w.WriteU8(0);
                });
            }

            DateTime res = op switch
            {
                0 => dt.AddTicks(checked(arg * TimeSpan.TicksPerDay)),
                1 => dt.AddTicks(checked(arg * TimeSpan.TicksPerHour)),
                2 => dt.AddTicks(checked(arg * TimeSpan.TicksPerMinute)),
                3 => dt.AddTicks(checked(arg * TimeSpan.TicksPerSecond)),
                4 => dt.AddTicks(checked(arg * TimeSpan.TicksPerMillisecond)),
                5 => dt + TimeSpan.FromTicks(checked(arg * TimeSpan.TicksPerMillisecond)),
                6 => dt - TimeSpan.FromTicks(checked(arg * TimeSpan.TicksPerMillisecond)),
                _ => throw new ArgumentOutOfRangeException(nameof(op))
            };

            return RpcOutcome.Ok(w =>
            {
                w.WriteI64(UtcTicksToUnixSecsFloor(res.Ticks));
                w.WriteI64(UtcTicksToUnixMillisFloor(res.Ticks));
                w.WriteI32(res.Year);
                w.WriteU8((byte)res.Month);
                w.WriteU8((byte)res.Day);
                w.WriteU8((byte)res.Hour);
                w.WriteU8((byte)res.Minute);
                w.WriteU8((byte)res.Second);
            });
        });
    }

    private static RpcOutcome HandleUtcOverflowEdge(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            DateTime res = op switch
            {
                0 => DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc).AddDays(1),
                1 => DateTime.SpecifyKind(DateTime.MinValue, DateTimeKind.Utc).AddDays(-1),
                _ => throw new ArgumentOutOfRangeException(nameof(op))
            };
            return RpcOutcome.Ok(w => w.WriteI128(TicksToNanos(res.Ticks - DateTime.UnixEpoch.Ticks)));
        });
    }

    private static RpcOutcome HandleUtcIso8601(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (!DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTime dt)
                || dt.Kind != DateTimeKind.Utc)
            {
                return RpcOutcome.ExpectedError("UtcDateTime ISO8601 パース失敗");
            }

            if (mode == 0)
            {
                return RpcOutcome.Ok(w =>
                {
                    w.WriteI64(UtcTicksToUnixMillisFloor(dt.Ticks));
                    w.WriteU32(UtcTicksToSubsecNanos(dt.Ticks));
                    w.WriteI32(dt.Year);
                    w.WriteU8((byte)dt.Month);
                    w.WriteU8((byte)dt.Day);
                    w.WriteU8((byte)dt.Hour);
                    w.WriteU8((byte)dt.Minute);
                    w.WriteU8((byte)dt.Second);
                });
            }

            return RpcOutcome.Ok(w => w.WriteString(dt.ToString("O", CultureInfo.InvariantCulture)));
        });
    }

    private static RpcOutcome HandleUtcHttpDate(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        long secs = reader.ReadI64();
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (mode == 0)
            {
                DateTime dt = DateTimeOffset.FromUnixTimeSeconds(secs).UtcDateTime;
                return RpcOutcome.Ok(w => w.WriteString(dt.ToString("r", CultureInfo.InvariantCulture)));
            }

            if (!DateTime.TryParseExact(
                    text.Trim(),
                    "r",
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out DateTime parsed))
            {
                return RpcOutcome.ExpectedError("HTTP-date パース失敗");
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteI64(UtcTicksToUnixSecsFloor(parsed.Ticks));
                w.WriteI32(parsed.Year);
                w.WriteU8((byte)parsed.Month);
                w.WriteU8((byte)parsed.Day);
                w.WriteU8((byte)parsed.Hour);
                w.WriteU8((byte)parsed.Minute);
                w.WriteU8((byte)parsed.Second);
            });
        });
    }

    private static RpcOutcome HandleUtcIsLeapYear(BinaryPayloadReader reader)
    {
        int year = reader.ReadI32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            bool isLeap = DateTime.IsLeapYear(year);
            return RpcOutcome.Ok(w => w.WriteBool(isLeap));
        });
    }

    private static RpcOutcome HandleUtcToOffsetAndNow(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        long unixSecs = reader.ReadI64();
        short offsetMinutes = checked((short)reader.ReadI32());
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (op == 1)
            {
                DateTime now = DateTime.UtcNow;
                return RpcOutcome.Ok(w => w.WriteBool(now.Year >= 2024 && now.Year <= 9999));
            }

            DateTimeOffset utc = DateTimeOffset.FromUnixTimeSeconds(unixSecs);
            DateTimeOffset converted = utc.ToOffset(TimeSpan.FromMinutes(offsetMinutes));
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32((short)(converted.Offset.Ticks / TimeSpan.TicksPerMinute));
                w.WriteI32(converted.Year);
                w.WriteU8((byte)converted.Month);
                w.WriteU8((byte)converted.Day);
                w.WriteU8((byte)converted.Hour);
                w.WriteU8((byte)converted.Minute);
                w.WriteU8((byte)converted.Second);
            });
        });
    }
}
