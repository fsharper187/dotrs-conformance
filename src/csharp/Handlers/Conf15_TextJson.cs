using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using DotrsConformanceOriginal.Protocol;

namespace DotrsConformanceOriginal.Handlers;

/// <summary>
/// ユニット conf-15（System.Text.Json）の .NET 11 基準ハンドラ群です。
/// </summary>
public sealed partial class Conf15_TextJson : IHandlerModule
{
    public void Register(HandlerRegistry registry)
    {
        registry.Register("System.Text.Json.JsonSerializer.ParseValue", HandleParseValue);
        registry.Register("System.Text.Json.JsonSerializer.ParseWithOptions", HandleParseWithOptions);
        registry.Register("System.Text.Json.JsonSerializer.ParseBytes", HandleParseBytes);
        registry.Register("System.Text.Json.JsonSerializer.SerializePrimitives", HandleSerializePrimitives);
        registry.Register("System.Text.Json.JsonSerializer.SerializeFormat", HandleSerializeFormat);
        registry.Register("System.Text.Json.JsonSerializer.DeserializeStruct", HandleDeserializeStruct);
        registry.Register("System.Text.Json.JsonSerializer.DuplicateKeys", HandleDuplicateKeys);
        registry.Register("System.Text.Json.JsonSerializer.ReaderBom", HandleReaderBom);
        registry.Register("System.Text.Json.JsonValue.NumberPrecision", HandleNumberPrecision);
        registry.Register("System.Text.Json.JsonValue.KindClassification", HandleKindClassification);
        registry.Register("System.Text.Json.JsonValue.SafeIndex", HandleSafeIndex);
        registry.Register("System.Text.Json.JsonObject.OrderAndMutation", HandleObjectOrderAndMutation);
        registry.Register("System.Text.Json.JsonWriter.WriteDocument", HandleWriterWriteDocument);
        registry.Register("System.Text.Json.JsonWriter.RejectNonFinite", HandleWriterRejectNonFinite);
        registry.Register("System.Text.Json.JsonWriter.ControlEscapes", HandleWriterControlEscapes);
    }

    private sealed class FormatSampleModel
    {
        [JsonPropertyName("name")]
        public string Name { get; set; } = string.Empty;

        [JsonPropertyName("note")]
        public string? Note { get; set; }

        [JsonPropertyName("tags")]
        public List<string> Tags { get; set; } = new();

        [JsonPropertyName("extra")]
        public int? Extra { get; set; }
    }

    private sealed class ConfigSampleModel
    {
        [JsonRequired]
        [JsonPropertyName("host")]
        public string Host { get; set; } = string.Empty;

        [JsonRequired]
        [JsonPropertyName("port")]
        public ushort Port { get; set; }

        [JsonRequired]
        [JsonPropertyName("enabled")]
        public bool Enabled { get; set; }

        [JsonPropertyName("note")]
        public string? Note { get; set; }
    }

    private static void WriteNormalizedElement(BinaryPayloadWriter w, JsonElement elem)
    {
        switch (elem.ValueKind)
        {
            case JsonValueKind.Null:
                w.WriteU8(0);
                break;
            case JsonValueKind.True:
                w.WriteU8(1);
                w.WriteBool(true);
                break;
            case JsonValueKind.False:
                w.WriteU8(1);
                w.WriteBool(false);
                break;
            case JsonValueKind.Number:
                if (elem.TryGetUInt64(out ulong u))
                {
                    w.WriteU8(2);
                    w.WriteU64(u);
                }
                else if (elem.TryGetInt64(out long i))
                {
                    w.WriteU8(3);
                    w.WriteI64(i);
                }
                else
                {
                    w.WriteU8(4);
                    w.WriteF64(elem.GetDouble());
                }
                break;
            case JsonValueKind.String:
                w.WriteU8(5);
                w.WriteString(elem.GetString() ?? string.Empty);
                break;
            case JsonValueKind.Array:
                w.WriteU8(6);
                w.WriteU32(checked((uint)elem.GetArrayLength()));
                foreach (JsonElement item in elem.EnumerateArray())
                {
                    WriteNormalizedElement(w, item);
                }
                break;
            case JsonValueKind.Object:
                w.WriteU8(7);
                var props = new List<JsonProperty>();
                foreach (JsonProperty prop in elem.EnumerateObject())
                {
                    props.Add(prop);
                }
                w.WriteU32(checked((uint)props.Count));
                for (int idx = 0; idx < props.Count; idx++)
                {
                    w.WriteString(props[idx].Name);
                    WriteNormalizedElement(w, props[idx].Value);
                }
                break;
            default:
                throw new InvalidOperationException($"未対応の JsonValueKind: {elem.ValueKind}");
        }
    }

    private static RpcOutcome HandleParseValue(BinaryPayloadReader reader)
    {
        string json = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            return RpcOutcome.Ok(w => WriteNormalizedElement(w, doc.RootElement));
        });
    }

    private static RpcOutcome HandleParseWithOptions(BinaryPayloadReader reader)
    {
        string json = reader.ReadString();
        bool allowComments = reader.ReadBool();
        bool allowTrailingCommas = reader.ReadBool();
        uint maxDepth = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var opts = new JsonDocumentOptions
            {
                CommentHandling = allowComments ? JsonCommentHandling.Skip : JsonCommentHandling.Disallow,
                AllowTrailingCommas = allowTrailingCommas,
                MaxDepth = checked((int)maxDepth)
            };
            using JsonDocument doc = JsonDocument.Parse(json, opts);
            return RpcOutcome.Ok(w => WriteNormalizedElement(w, doc.RootElement));
        });
    }

    private static RpcOutcome HandleParseBytes(BinaryPayloadReader reader)
    {
        byte[] bytes = reader.ReadBytes();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using JsonDocument doc = JsonDocument.Parse(bytes);
            return RpcOutcome.Ok(w => WriteNormalizedElement(w, doc.RootElement));
        });
    }

    private static RpcOutcome HandleSerializePrimitives(BinaryPayloadReader reader)
    {
        byte kind = reader.ReadU8();
        bool boolVal = reader.ReadBool();
        long i64Val = reader.ReadI64();
        ulong u64Val = reader.ReadU64();
        double f64Val = reader.ReadF64();
        string strVal = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var opts = new JsonSerializerOptions
            {
                Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            };
            string encoded = kind switch
            {
                0 => JsonSerializer.Serialize(boolVal, opts),
                1 => JsonSerializer.Serialize(i64Val, opts),
                2 => JsonSerializer.Serialize(u64Val, opts),
                3 => JsonSerializer.Serialize(f64Val, opts),
                4 => JsonSerializer.Serialize(strVal, opts),
                _ => throw new ArgumentOutOfRangeException(nameof(kind))
            };
            return RpcOutcome.Ok(w => w.WriteString(encoded));
        });
    }

    private static RpcOutcome HandleSerializeFormat(BinaryPayloadReader reader)
    {
        bool pretty = reader.ReadBool();
        bool ignoreNull = reader.ReadBool();
        string name = reader.ReadString();
        string? optNote = reader.ReadOptionClass(static r => r.ReadString());
        string[] tags = reader.ReadStringArray();
        int? optNum = reader.ReadOption(static r => r.ReadI32());
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var model = new FormatSampleModel
            {
                Name = name,
                Note = optNote,
                Tags = new List<string>(tags),
                Extra = optNum
            };
            var opts = new JsonSerializerOptions
            {
                WriteIndented = pretty,
                NewLine = "\n",
                DefaultIgnoreCondition = ignoreNull ? JsonIgnoreCondition.WhenWritingNull : JsonIgnoreCondition.Never,
                Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            };
            string encoded = JsonSerializer.Serialize(model, opts);
            return RpcOutcome.Ok(w => w.WriteString(encoded));
        });
    }

    private static RpcOutcome HandleDeserializeStruct(BinaryPayloadReader reader)
    {
        string json = reader.ReadString();
        bool caseInsensitive = reader.ReadBool();
        bool allowComments = reader.ReadBool();
        bool allowTrailingCommas = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var opts = new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = caseInsensitive,
                ReadCommentHandling = allowComments ? JsonCommentHandling.Skip : JsonCommentHandling.Disallow,
                AllowTrailingCommas = allowTrailingCommas
            };
            ConfigSampleModel model = JsonSerializer.Deserialize<ConfigSampleModel>(json, opts)
                ?? throw new JsonException("デシリアライズ結果が null です");
            return RpcOutcome.Ok(w =>
            {
                w.WriteString(model.Host);
                w.WriteU16(model.Port);
                w.WriteBool(model.Enabled);
                w.WriteOptionClass(model.Note, static (pw, s) => pw.WriteString(s));
            });
        });
    }

    private static RpcOutcome HandleDuplicateKeys(BinaryPayloadReader reader)
    {
        string json = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            Dictionary<string, long> dict = JsonSerializer.Deserialize<Dictionary<string, long>>(json)
                ?? throw new JsonException("辞書デシリアライズ結果が null です");
            long aVal = dict["a"];
            long bVal = dict["b"];
            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(checked((uint)dict.Count));
                w.WriteI64(aVal);
                w.WriteI64(bVal);
            });
        });
    }

    private static RpcOutcome HandleReaderBom(BinaryPayloadReader reader)
    {
        byte[] bytes = reader.ReadBytes();
        _ = reader.ReadBool();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream(bytes, writable: false);
            using JsonDocument doc = JsonSerializer.Deserialize<JsonDocument>(ms)
                ?? throw new JsonException("ストリームデシリアライズ結果が null です");
            return RpcOutcome.Ok(w => WriteNormalizedElement(w, doc.RootElement));
        });
    }

    private static RpcOutcome HandleNumberPrecision(BinaryPayloadReader reader)
    {
        string json = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            bool hasI64 = root.TryGetInt64(out long iVal);
            bool hasU64 = root.TryGetUInt64(out ulong uVal);
            double fVal = root.GetDouble();
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(hasI64);
                w.WriteI64(hasI64 ? iVal : 0);
                w.WriteBool(hasU64);
                w.WriteU64(hasU64 ? uVal : 0);
                w.WriteF64(fVal);
            });
        });
    }

    private static RpcOutcome HandleKindClassification(BinaryPayloadReader reader)
    {
        string json = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            string kindStr = doc.RootElement.ValueKind switch
            {
                JsonValueKind.Null => "Null",
                JsonValueKind.True => "True",
                JsonValueKind.False => "False",
                JsonValueKind.Number => "Number",
                JsonValueKind.String => "String",
                JsonValueKind.Array => "Array",
                JsonValueKind.Object => "Object",
                _ => "Undefined"
            };
            return RpcOutcome.Ok(w => w.WriteString(kindStr));
        });
    }

    private static RpcOutcome HandleSafeIndex(BinaryPayloadReader reader)
    {
        string json = reader.ReadString();
        byte op = reader.ReadU8();
        string key1 = reader.ReadString();
        string key2 = reader.ReadString();
        uint idx = reader.ReadU32();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            JsonNode? root = JsonNode.Parse(json);
            JsonNode? target = op switch
            {
                0 => root![key1],
                1 => root![checked((int)idx)],
                2 => root![key1]![key2]![checked((int)idx)],
                _ => throw new ArgumentOutOfRangeException(nameof(op))
            };
            bool isNull = target is null || target.GetValueKind() == JsonValueKind.Null;
            long? i64Val = null;
            if (!isNull && target is JsonValue jv && jv.TryGetValue<long>(out long parsed))
            {
                i64Val = parsed;
            }
            return RpcOutcome.Ok(w =>
            {
                w.WriteBool(isNull);
                w.WriteOption(i64Val, static (pw, v) => pw.WriteI64(v));
            });
        });
    }

    private static RpcOutcome HandleObjectOrderAndMutation(BinaryPayloadReader reader)
    {
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            var obj = new JsonObject
            {
                ["third"] = 3L,
                ["first"] = 1L,
                ["second"] = 2L
            };
            obj["first"] = 100L;
            obj.Remove("third");
            obj["fourth"] = 4L;

            var keys = new List<string>(obj.Count);
            var vals = new List<long>(obj.Count);
            foreach (KeyValuePair<string, JsonNode?> kv in obj)
            {
                keys.Add(kv.Key);
                vals.Add(kv.Value!.GetValue<long>());
            }

            var opts = new JsonSerializerOptions
            {
                Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            };
            string jsonText = obj.ToJsonString(opts);

            return RpcOutcome.Ok(w =>
            {
                w.WriteU32(checked((uint)obj.Count));
                w.WriteStringArray(keys);
                w.WriteArray(vals, static (pw, v) => pw.WriteI64(v));
                w.WriteString(jsonText);
            });
        });
    }

    private static RpcOutcome HandleWriterWriteDocument(BinaryPayloadReader reader)
    {
        bool pretty = reader.ReadBool();
        byte caseId = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream();
            var writerOpts = new JsonWriterOptions
            {
                Indented = pretty,
                NewLine = "\n",
                Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            };
            using (var writer = new Utf8JsonWriter(ms, writerOpts))
            {
                switch (caseId)
                {
                    case 0:
                        writer.WriteStartObject();
                        writer.WriteStartArray("arr");
                        writer.WriteEndArray();
                        writer.WriteStartObject("obj");
                        writer.WriteEndObject();
                        writer.WriteEndObject();
                        break;
                    case 1:
                        writer.WriteStartObject();
                        writer.WriteString("name", "dotrs");
                        writer.WriteNumber("count", 42L);
                        writer.WriteNumber("neg", -7L);
                        writer.WriteNumber("u64max", ulong.MaxValue);
                        writer.WriteNumber("i64min", long.MinValue);
                        writer.WriteBoolean("flag", true);
                        writer.WriteNull("none");
                        writer.WriteStartArray("items");
                        writer.WriteNumberValue(1L);
                        writer.WriteNumberValue(2L);
                        writer.WriteEndArray();
                        writer.WriteStartArray("empty_arr");
                        writer.WriteEndArray();
                        writer.WriteStartObject("empty_obj");
                        writer.WriteEndObject();
                        writer.WriteEndObject();
                        break;
                    case 2:
                        writer.WriteStartObject();
                        writer.WriteString("text", "quote\"backslash\\line\ncr\rtab\tslash/日本語テスト");
                        writer.WriteEndObject();
                        break;
                    case 3:
                        writer.WriteStartObject();
                        writer.WriteString("emoji", "🚀");
                        writer.WriteEndObject();
                        break;
                    default:
                        throw new ArgumentOutOfRangeException(nameof(caseId));
                }
            }
            return RpcOutcome.Ok(w => w.WriteBytes(ms.ToArray()));
        });
    }

    private static RpcOutcome HandleWriterRejectNonFinite(BinaryPayloadReader reader)
    {
        byte kind = reader.ReadU8();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            double val = kind switch
            {
                0 => double.NaN,
                1 => double.PositiveInfinity,
                2 => double.NegativeInfinity,
                _ => throw new ArgumentOutOfRangeException(nameof(kind))
            };
            using var ms = new MemoryStream();
            using var writer = new Utf8JsonWriter(ms);
            writer.WriteNumberValue(val);
            writer.Flush();
            return RpcOutcome.Ok(w => w.WriteBytes(ms.ToArray()));
        });
    }

    private static RpcOutcome HandleWriterControlEscapes(BinaryPayloadReader reader)
    {
        string text = reader.ReadString();
        reader.EnsureExhausted();

        return HandlerRegistry.ExecuteDomain(() =>
        {
            using var ms = new MemoryStream();
            var writerOpts = new JsonWriterOptions
            {
                Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            };
            using (var writer = new Utf8JsonWriter(ms, writerOpts))
            {
                writer.WriteStringValue(text);
            }
            string raw = Encoding.UTF8.GetString(ms.ToArray());
            return RpcOutcome.Ok(w => w.WriteString(raw));
        });
    }
}
