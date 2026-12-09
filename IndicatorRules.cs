namespace RobloxIntegrityChecker;

/// <summary>
/// Conservative, deterministic triage rules. A match creates a review lead only;
/// this class never determines that a person cheated.
/// </summary>
public static class IndicatorRules
{
    private static readonly string[] ProcessTerms =
    [
        "executor", "inject", "exploit", "cheat", "script-hub", "lua-mod", "unlocker"
    ];

    private static readonly string[] FileTerms =
    [
        "executor", "inject", "exploit", "cheat", "script-hub", "lua-mod", "unlocker"
    ];

    private static readonly string[] SettingTerms =
    [
        "teleport", "speedhack", "flyhack", "hitbox", "noclip", "no_clip",
        "aimbot", "aim_assist", "wallhack"
    ];

    public static bool HasProcessKeyword(string? value) =>
        ContainsAny(value, ProcessTerms);

    public static bool HasFileReviewName(string? value) =>
        ContainsAny(value, FileTerms);

    public static bool HasReviewSettingName(string? value) =>
        ContainsAny(value, SettingTerms);

    private static bool ContainsAny(string? value, IEnumerable<string> terms)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        return terms.Any(term => value.Contains(term, StringComparison.OrdinalIgnoreCase));
    }
}
