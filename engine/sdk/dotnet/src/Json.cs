using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace StateLoop.Client;

static class Json
{
    // Let the engine enforce nesting limits; payloads up to 60 levels plus envelope fields exceed the default 64.
    const int MaxDepth = 256;

    public static readonly JsonSerializerOptions Options = new() { MaxDepth = MaxDepth, Encoder = new StrictEncoder() };

    public static JsonObject Parse(byte[] line) =>
        JsonNode.Parse(line, documentOptions: new JsonDocumentOptions { MaxDepth = MaxDepth })!.AsObject();

    /// <summary>Reject lone UTF-16 surrogates instead of silently replacing them with U+FFFD.</summary>
    sealed unsafe class StrictEncoder : JavaScriptEncoder
    {
        public override int MaxOutputCharactersPerInputCharacter => Default.MaxOutputCharactersPerInputCharacter;

        public override int FindFirstCharacterToEncode(char* text, int textLength)
        {
            for (var i = 0; i < textLength; i++)
            {
                if (!char.IsSurrogate(text[i])) continue;
                if (i + 1 == textLength || !char.IsSurrogatePair(text[i], text[i + 1]))
                    throw new EngineException("E_INPUT", $"Text contains an unpaired surrogate (U+{(int)text[i]:X4})");
                i++;
            }
            return Default.FindFirstCharacterToEncode(text, textLength);
        }

        public override bool TryEncodeUnicodeScalar(int unicodeScalar, char* buffer, int bufferLength, out int numberOfCharactersWritten) =>
            Default.TryEncodeUnicodeScalar(unicodeScalar, buffer, bufferLength, out numberOfCharactersWritten);

        public override bool WillEncode(int unicodeScalar) => Default.WillEncode(unicodeScalar);
    }
}
