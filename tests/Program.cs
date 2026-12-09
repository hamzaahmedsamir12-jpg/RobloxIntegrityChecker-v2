using RobloxIntegrityChecker;

var cases = new (string Name, bool Expected, bool Actual)[]
{
    ("ordinary Roblox process name", false, IndicatorRules.HasProcessKeyword("RobloxPlayerBeta")),
    ("executor keyword is a review lead", true, IndicatorRules.HasProcessKeyword("sample-executor.exe")),
    ("keyword matching ignores case", true, IndicatorRules.HasProcessKeyword("INJECTOR")),
    ("empty process metadata is safe", false, IndicatorRules.HasProcessKeyword("")),
    ("ordinary render setting is not a review match", false, IndicatorRules.HasReviewSettingName("DFIntRenderQuality")),
    ("speedhack setting name is a review lead", true, IndicatorRules.HasReviewSettingName("SpeedHackEnabled")),
    ("ordinary camera setting is not automatically suspicious", false, IndicatorRules.HasReviewSettingName("CameraMode")),
    ("null setting is safe", false, IndicatorRules.HasReviewSettingName(null)),
    ("executor-like file name is a review lead", true, IndicatorRules.HasFileReviewName("sample-executor.dll")),
    ("ordinary Roblox file name is not a review lead", false, IndicatorRules.HasFileReviewName("RobloxPlayerBeta.exe")),
    ("file keyword matching ignores case", true, IndicatorRules.HasFileReviewName("INJECTOR.DAT")),
    ("empty file name is safe", false, IndicatorRules.HasFileReviewName(""))
};

int failures = 0;
foreach (var item in cases)
{
    bool passed = item.Expected == item.Actual;
    Console.WriteLine($"{(passed ? "PASS" : "FAIL")} {item.Name}");
    if (!passed) failures++;
}

Console.WriteLine($"{cases.Length - failures}/{cases.Length} tests passed.");
return failures == 0 ? 0 : 1;
