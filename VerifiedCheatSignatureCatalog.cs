namespace RobloxIntegrityChecker;

internal sealed record VerifiedCheatSignature(
    string Sha256,
    string Name,
    string Source,
    string Reference,
    string VerifiedOn);

/// <summary>
/// Exact-hash catalog for high-confidence file identification.
/// Keep it empty unless entries have independently verified provenance.
/// </summary>
internal static class VerifiedCheatSignatureCatalog
{
    public const string Version = "2026.12-empty";

    // Add only complete SHA-256 hashes with a named source, reference, and date.
    // No sample or guessed hashes are included.
    private static readonly VerifiedCheatSignature[] Entries = Array.Empty<VerifiedCheatSignature>();

    public static int Count => Entries.Length;

    public static bool IsCandidate(string path)
    {
        string extension = Path.GetExtension(path);
        return extension.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".asi", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".sys", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".ocx", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".scr", StringComparison.OrdinalIgnoreCase) ||
               extension.Equals(".com", StringComparison.OrdinalIgnoreCase);
    }

    public static bool TryMatch(string sha256, out VerifiedCheatSignature signature)
    {
        signature = Entries.FirstOrDefault(entry =>
            entry.Sha256.Length == 64 &&
            entry.Sha256.All(Uri.IsHexDigit) &&
            !string.IsNullOrWhiteSpace(entry.Name) &&
            !string.IsNullOrWhiteSpace(entry.Source) &&
            !string.IsNullOrWhiteSpace(entry.Reference) &&
            DateOnly.TryParse(entry.VerifiedOn, out _) &&
            string.Equals(entry.Sha256, sha256, StringComparison.OrdinalIgnoreCase))!;
        return signature is not null;
    }
}
