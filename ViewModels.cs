using System.Windows;
using ThreatX.Core;

namespace ThreatX.UI;

/// <summary>A labelled horizontal bar on the Statistics tab.</summary>
public sealed class StatRow
{
    public string Label { get; init; } = "";
    public string Sub { get; init; } = "";
    public int Count { get; init; }
    public double Fraction { get; init; }
    public string Color { get; init; } = "#7C5CFF";
    public object? Tag { get; init; }
    public GridLength BarStar => new(Math.Max(Fraction, 0.0001), GridUnitType.Star);
    public GridLength RestStar => new(Math.Max(1 - Fraction, 0.0001), GridUnitType.Star);
}

/// <summary>A vertical bar in the 14-day chart.</summary>
public sealed class DayBar
{
    public string Label { get; init; } = "";
    public int Count { get; init; }
    public double Fraction { get; init; }
    public string Tooltip => $"{Label}: {Count} threat{(Count == 1 ? "" : "s")}";
    public GridLength BarStar => new(Math.Max(Fraction, 0.0001), GridUnitType.Star);
    public GridLength RestStar => new(Math.Max(1 - Fraction, 0.0001), GridUnitType.Star);
}

/// <summary>A card on the Threat Types tab.</summary>
public sealed class TypeCard
{
    public ThreatCategory Category { get; init; }
    public string Name { get; init; } = "";
    public string Description { get; init; } = "";
    public string Color { get; init; } = "";
    public int Count { get; init; }
    public int Last24h { get; init; }
    public string LastSeen { get; init; } = "";
    public double Opacity => Count == 0 ? 0.55 : 1.0;
}

public sealed class CategoryToggle
{
    public ThreatCategory Category { get; init; }
    public string Name { get; init; } = "";
    public string Color { get; init; } = "";
    public bool Notify { get; set; } = true;
}

public sealed class CountryToggle
{
    public string Code { get; init; } = "";
    public string Name { get; init; } = "";
    public int Count { get; init; }
    public bool Notify { get; set; } = true;
    public string Label => $"{Name} ({Code}) — {Count} threat{(Count == 1 ? "" : "s")}";
}

public sealed class FilterOption
{
    public string Label { get; init; } = "";
    public object? Value { get; init; }
    public override string ToString() => Label;
}

/// <summary>Everything the Settings tab edits; applied only when you click Save.</summary>
public sealed class SettingsVm
{
    public AppSettings S { get; init; } = new();
    public Secrets K { get; init; } = new();
    public List<CategoryToggle> Categories { get; init; } = new();
    public List<CountryToggle> Countries { get; init; } = new();
    public string ExtraMutedCountries { get; set; } = "";
    public Array Severities { get; } = Enum.GetValues(typeof(Severity));
}
