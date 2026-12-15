using System.Globalization;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

public sealed partial class Conf03_SystemDateTime
{
    private static RpcOutcome HandleOffsetFromUtc(BinaryPayloadReader reader)
    {
        long unixMillis = reader.ReadI64();
        short offsetMinutes = checked((short)reader.ReadI32());
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            DateTimeOffset dto = DateTimeOffset.FromUnixTimeMilliseconds(unixMillis)
                .ToOffset(TimeSpan.FromMinutes(offsetMinutes));
            uint subsecNanos = UtcTicksToSubsecNanos(dto.UtcTicks);
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32((short)(dto.Offset.Ticks / TimeSpan.TicksPerMinute));
                w.WriteI128(TicksToNanos(dto.Offset.Ticks));
                w.WriteI64(UtcTicksToUnixSecsFloor(dto.UtcTicks));
                w.WriteI64(UtcTicksToUnixMillisFloor(dto.UtcTicks));
                w.WriteU16((ushort)(subsecNanos / 1_000_000U));
                w.WriteI32(dto.Year);
                w.WriteU8((byte)dto.Month);
                w.WriteU8((byte)dto.Day);
                w.WriteU8((byte)dto.Hour);
                w.WriteU8((byte)dto.Minute);
                w.WriteU8((byte)dto.Second);
                w.WriteU8((byte)dto.DayOfWeek);
                w.WriteU16((ushort)dto.DayOfYear);
            });
        });
    }

    private static RpcOutcome HandleOffsetFromYmdHms(BinaryPayloadReader reader)
    {
        int year = reader.ReadI32();
        byte month = reader.ReadU8();
        byte day = reader.ReadU8();
        byte hour = reader.ReadU8();
        byte minute = reader.ReadU8();
        byte second = reader.ReadU8();
        uint nano = reader.ReadU32();
        short offsetMinutes = checked((short)reader.ReadI32());
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (nano >= 1_000_000_000 || nano % NanosPerTick != 0)
            {
                throw new ArgumentOutOfRangeException(nameof(nano));
            }
            var dto = new DateTimeOffset(year, month, day, hour, minute, second, TimeSpan.FromMinutes(offsetMinutes))
                .AddTicks(nano / NanosPerTick);
            return RpcOutcome.Ok(w =>
            {
                w.WriteI64(UtcTicksToUnixSecsFloor(dto.UtcTicks));
                w.WriteI64(UtcTicksToUnixMillisFloor(dto.UtcTicks));
                w.WriteI128(TicksToNanos(dto.UtcTicks - DateTime.UnixEpoch.Ticks));
                w.WriteU32(UtcTicksToSubsecNanos(dto.UtcTicks));
                w.WriteI32((short)(dto.Offset.Ticks / TimeSpan.TicksPerMinute));
            });
        });
    }

    private static RpcOutcome HandleOffsetCompareAndWithOffset(BinaryPayloadReader reader)
    {
        string aIso = reader.ReadString();
        string bIso = reader.ReadString();
        short newOffset = checked((short)reader.ReadI32());
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (!DateTimeOffset.TryParse(aIso, CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTimeOffset a)
                || !DateTimeOffset.TryParse(bIso, CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTimeOffset b))
            {
                return RpcOutcome.ExpectedError("OffsetDateTime パース失敗");
            }

            DateTimeOffset shifted = a.ToOffset(TimeSpan.FromMinutes(newOffset));
            int cmp = a.CompareTo(b) switch
            {
                < 0 => -1,
                > 0 => 1,
                0 => 0
            };
            long diffMillis = (a - b).Ticks / TimeSpan.TicksPerMillisecond;

            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(a == b);
                w.WriteI32(cmp);
                w.WriteBool(a.EqualsExact(b));
                w.WriteI64(diffMillis);
                w.WriteI32(shifted.Year);
                w.WriteU8((byte)shifted.Month);
                w.WriteU8((byte)shifted.Day);
                w.WriteU8((byte)shifted.Hour);
                w.WriteI32((short)(shifted.Offset.Ticks / TimeSpan.TicksPerMinute));
            });
        });
    }

    private static RpcOutcome HandleOffsetIso8601(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (!DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTimeOffset dto))
            {
                return RpcOutcome.ExpectedError("OffsetDateTime ISO8601 パース失敗");
            }

            if (mode == 0)
            {
                return RpcOutcome.Ok(w =>
                {
                    w.WriteI64(UtcTicksToUnixMillisFloor(dto.UtcTicks));
                    w.WriteU32(UtcTicksToSubsecNanos(dto.UtcTicks));
                    w.WriteI32((short)(dto.Offset.Ticks / TimeSpan.TicksPerMinute));
                    w.WriteI32(dto.Year);
                    w.WriteU8((byte)dto.Month);
                    w.WriteU8((byte)dto.Day);
                    w.WriteU8((byte)dto.Hour);
                    w.WriteU8((byte)dto.Minute);
                    w.WriteU8((byte)dto.Second);
                });
            }

            return RpcOutcome.Ok(w => w.WriteString(dto.ToString("O", CultureInfo.InvariantCulture)));
        });
    }

    private static RpcOutcome HandleOffsetArithmetic(BinaryPayloadReader reader)
    {
        long baseMillis = reader.ReadI64();
        short offsetMinutes = checked((short)reader.ReadI32());
        byte op = reader.ReadU8();
        long arg = reader.ReadI64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            DateTimeOffset dto = DateTimeOffset.FromUnixTimeMilliseconds(baseMillis)
                .ToOffset(TimeSpan.FromMinutes(offsetMinutes));
            DateTimeOffset res = op switch
            {
                0 => dto.AddTicks(checked(arg * TimeSpan.TicksPerDay)),
                1 => dto.AddTicks(checked(arg * TimeSpan.TicksPerHour)),
                2 => dto.AddTicks(checked(arg * TimeSpan.TicksPerMinute)),
                3 => dto.AddTicks(checked(arg * TimeSpan.TicksPerSecond)),
                4 => dto.AddTicks(checked(arg * TimeSpan.TicksPerMillisecond)),
                5 => dto + TimeSpan.FromTicks(checked(arg * TimeSpan.TicksPerMillisecond)),
                6 => dto - TimeSpan.FromTicks(checked(arg * TimeSpan.TicksPerMillisecond)),
                _ => throw new ArgumentOutOfRangeException(nameof(op))
            };

            return RpcOutcome.Ok(w =>
            {
                w.WriteI64(UtcTicksToUnixMillisFloor(res.UtcTicks));
                w.WriteI32((short)(res.Offset.Ticks / TimeSpan.TicksPerMinute));
                w.WriteI32(res.Year);
                w.WriteU8((byte)res.Month);
                w.WriteU8((byte)res.Day);
                w.WriteU8((byte)res.Hour);
                w.WriteU8((byte)res.Minute);
                w.WriteU8((byte)res.Second);
            });
        });
    }

    private static RpcOutcome HandleLocalOffset(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            TimeSpan localOffset = TimeZoneInfo.Local.GetUtcOffset(DateTime.UtcNow);
            long rawMins = localOffset.Ticks / TimeSpan.TicksPerMinute;
            short clampedMins = (short)Math.Clamp(rawMins, -840L, 840L);
            TimeSpan clampedSpan = TimeSpan.FromMinutes(clampedMins);
            bool utcOk = DateTimeOffset.UtcNow.Year >= 2024;
            bool localEq = DateTimeOffset.Now.Offset == localOffset;

            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(clampedMins);
                w.WriteI128(TicksToNanos(clampedSpan.Ticks));
                w.WriteBool(utcOk);
                w.WriteBool(localEq);
            });
        });
    }

    private static RpcOutcome HandleDateOnlyFromYmd(BinaryPayloadReader reader)
    {
        int year = reader.ReadI32();
        byte month = reader.ReadU8();
        byte day = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var d = new DateOnly(year, month, day);
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(d.Year);
                w.WriteU8((byte)d.Month);
                w.WriteU8((byte)d.Day);
                w.WriteU8((byte)d.DayOfWeek);
                w.WriteU16((ushort)d.DayOfYear);
                w.WriteString(d.ToString("O", CultureInfo.InvariantCulture));
            });
        });
    }

    private static RpcOutcome HandleDateOnlyDaysInMonth(BinaryPayloadReader reader)
    {
        int year = reader.ReadI32();
        byte month = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            int days = DateTime.DaysInMonth(year, month);
            return RpcOutcome.Ok(w => w.WriteU8((byte)days));
        });
    }

    private static RpcOutcome HandleDateOnlyAdd(BinaryPayloadReader reader)
    {
        int year = reader.ReadI32();
        byte month = reader.ReadU8();
        byte day = reader.ReadU8();
        byte op = reader.ReadU8();
        long arg = reader.ReadI64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var d = new DateOnly(year, month, day);
            DateOnly res = op switch
            {
                0 => d.AddDays(checked((int)arg)),
                1 => d.AddMonths(checked((int)arg)),
                2 => d.AddYears(checked((int)arg)),
                _ => throw new ArgumentOutOfRangeException(nameof(op))
            };
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(res.Year);
                w.WriteU8((byte)res.Month);
                w.WriteU8((byte)res.Day);
                w.WriteString(res.ToString("O", CultureInfo.InvariantCulture));
            });
        });
    }

    private static RpcOutcome HandleDateOnlyDaysSince(BinaryPayloadReader reader)
    {
        int y1 = reader.ReadI32();
        byte m1 = reader.ReadU8();
        byte d1 = reader.ReadU8();
        int y2 = reader.ReadI32();
        byte m2 = reader.ReadU8();
        byte d2 = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var a = new DateOnly(y1, m1, d1);
            var b = new DateOnly(y2, m2, d2);
            long diff = (long)a.DayNumber - b.DayNumber;
            return RpcOutcome.Ok(w => w.WriteI64(diff));
        });
    }

    private static RpcOutcome HandleDateOnlyEpochAndDefault(BinaryPayloadReader reader)
    {
        int year = reader.ReadI32();
        byte month = reader.ReadU8();
        byte day = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var d = new DateOnly(year, month, day);
            DateOnly def = default;
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(d.DayNumber);
                w.WriteString(def.ToString("O", CultureInfo.InvariantCulture));
            });
        });
    }

    private static RpcOutcome HandleDateOnlyTryParse(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (!DateOnly.TryParseExact(text.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateOnly d))
            {
                return RpcOutcome.ExpectedError("DateOnly パース失敗");
            }
            return RpcOutcome.Ok(w =>
            {
                w.WriteI32(d.Year);
                w.WriteU8((byte)d.Month);
                w.WriteU8((byte)d.Day);
                w.WriteString(d.ToString("O", CultureInfo.InvariantCulture));
            });
        });
    }

    private static RpcOutcome HandleDateOnlyAndTime(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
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
            if (mode == 2)
            {
                DateOnly todayUtc = DateOnly.FromDateTime(DateTime.UtcNow);
                return RpcOutcome.Ok(w => w.WriteBool(todayUtc.Year >= 2024 && todayUtc.Year <= 9999));
            }

            if (nano >= 1_000_000_000 || nano % NanosPerTick != 0)
            {
                throw new ArgumentOutOfRangeException(nameof(nano));
            }

            var d = new DateOnly(year, month, day);
            var t = new TimeOnly(hour, minute, second).Add(TimeSpan.FromTicks(nano / NanosPerTick));
            DateTime dt = d.ToDateTime(t, DateTimeKind.Utc);

            if (mode == 0)
            {
                return RpcOutcome.Ok(w =>
                {
                    w.WriteI64(UtcTicksToUnixMillisFloor(dt.Ticks));
                    w.WriteI32(dt.Year);
                    w.WriteU8((byte)dt.Month);
                    w.WriteU8((byte)dt.Day);
                    w.WriteU8((byte)dt.Hour);
                    w.WriteU8((byte)dt.Minute);
                    w.WriteU8((byte)dt.Second);
                });
            }

            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(UtcTicksToSubsecNanos(dt.Ticks));
                w.WriteString(dt.ToString("O", CultureInfo.InvariantCulture));
            });
        });
    }

    private static RpcOutcome HandleTimeOnlyFromHms(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        byte hour = reader.ReadU8();
        byte minute = reader.ReadU8();
        byte second = reader.ReadU8();
        uint subsec = reader.ReadU32();
        ulong nanosSinceMidnight = reader.ReadU64();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            TimeOnly t = mode switch
            {
                0 => new TimeOnly(hour, minute, second),
                1 => new TimeOnly(hour, minute, second, checked((int)subsec)),
                2 => subsec < 1_000_000_000 && (long)subsec % NanosPerTick == 0
                    ? new TimeOnly(hour, minute, second).Add(TimeSpan.FromTicks((long)subsec / NanosPerTick))
                    : throw new ArgumentOutOfRangeException(nameof(subsec)),
                3 => nanosSinceMidnight % (ulong)NanosPerTick == 0
                    ? new TimeOnly(checked((long)(nanosSinceMidnight / (ulong)NanosPerTick)))
                    : throw new ArgumentOutOfRangeException(nameof(nanosSinceMidnight)),
                _ => throw new ArgumentOutOfRangeException(nameof(mode))
            };

            uint subsecNanos = (uint)((t.Ticks % TimeSpan.TicksPerSecond) * NanosPerTick);
            return RpcOutcome.Ok(w =>
            {
                w.WriteU64((ulong)t.Ticks * (ulong)NanosPerTick);
                w.WriteU8((byte)t.Hour);
                w.WriteU8((byte)t.Minute);
                w.WriteU8((byte)t.Second);
                w.WriteU16((ushort)t.Millisecond);
                w.WriteU32(subsecNanos);
            });
        });
    }

    private static RpcOutcome HandleTimeOnlyAddAndElapsed(BinaryPayloadReader reader)
    {
        byte op = reader.ReadU8();
        byte h1 = reader.ReadU8();
        byte m1 = reader.ReadU8();
        byte s1 = reader.ReadU8();
        ushort ms1 = reader.ReadU16();
        long argMillis = reader.ReadI64();
        byte h2 = reader.ReadU8();
        byte m2 = reader.ReadU8();
        byte s2 = reader.ReadU8();
        ushort ms2 = reader.ReadU16();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var t1 = new TimeOnly(h1, m1, s1, ms1);
            if (op == 0)
            {
                TimeOnly res = t1.Add(TimeSpan.FromTicks(checked(argMillis * TimeSpan.TicksPerMillisecond)), out int wrappedDays);
                return RpcOutcome.Ok(w =>
                {
                    w.WriteU64((ulong)res.Ticks * (ulong)NanosPerTick);
                    w.WriteI64(wrappedDays);
                    w.WriteU8((byte)res.Hour);
                    w.WriteU8((byte)res.Minute);
                    w.WriteU8((byte)res.Second);
                    w.WriteU16((ushort)res.Millisecond);
                });
            }
            if (op == 1)
            {
                TimeOnly res = t1.Add(TimeSpan.FromTicks(checked(argMillis * TimeSpan.TicksPerMillisecond)));
                return RpcOutcome.Ok(w =>
                {
                    w.WriteU64((ulong)res.Ticks * (ulong)NanosPerTick);
                    w.WriteI64(0);
                    w.WriteU8((byte)res.Hour);
                    w.WriteU8((byte)res.Minute);
                    w.WriteU8((byte)res.Second);
                    w.WriteU16((ushort)res.Millisecond);
                });
            }
            if (op == 2)
            {
                var t2 = new TimeOnly(h2, m2, s2, ms2);
                TimeSpan elapsed = t1 - t2;
                return RpcOutcome.Ok(w =>
                {
                    w.WriteU64((ulong)elapsed.Ticks * (ulong)NanosPerTick);
                    w.WriteI64(0);
                    w.WriteU8((byte)elapsed.Hours);
                    w.WriteU8((byte)elapsed.Minutes);
                    w.WriteU8((byte)elapsed.Seconds);
                    w.WriteU16((ushort)elapsed.Milliseconds);
                });
            }
            throw new ArgumentOutOfRangeException(nameof(op));
        });
    }

    private static RpcOutcome HandleTimeOnlyIso8601AndParse(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (!TimeOnly.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.None, out TimeOnly t))
            {
                return RpcOutcome.ExpectedError("TimeOnly パース失敗");
            }

            if (mode == 0)
            {
                uint subsecNanos = (uint)((t.Ticks % TimeSpan.TicksPerSecond) * NanosPerTick);
                return RpcOutcome.Ok(w =>
                {
                    w.WriteU64((ulong)t.Ticks * (ulong)NanosPerTick);
                    w.WriteU8((byte)t.Hour);
                    w.WriteU8((byte)t.Minute);
                    w.WriteU8((byte)t.Second);
                    w.WriteU16((ushort)t.Millisecond);
                    w.WriteU32(subsecNanos);
                });
            }

            return RpcOutcome.Ok(w => w.WriteString(t.ToString("O", CultureInfo.InvariantCulture)));
        });
    }

    private static RpcOutcome HandleDayOfWeekInspect(BinaryPayloadReader reader)
    {
        byte mode = reader.ReadU8();
        byte raw = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            if (mode != 0 || raw > 6)
            {
                throw new ArgumentOutOfRangeException(nameof(raw));
            }
            DayOfWeek dow = (DayOfWeek)raw;
            int cmpSat = dow.CompareTo(DayOfWeek.Saturday) switch
            {
                < 0 => -1,
                > 0 => 1,
                0 => 0
            };
            return RpcOutcome.Ok(w =>
            {
                w.WriteU8((byte)dow);
                w.WriteI32(cmpSat);
            });
        });
    }
}
