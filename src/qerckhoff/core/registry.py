"""A registry that remembers every available rule by its id."""

from qerckhoff.core.rule import Rule


class RuleRegistry:
    """Holds one instance of each registered rule."""

    def __init__(self) -> None:
        self._rules: dict[str, Rule] = {}

    def register(self, rule_class: type[Rule]) -> type[Rule]:
        """Add a rule. Can be used as a class decorator."""
        rule = rule_class()
        if rule.rule_id in self._rules:
            raise ValueError(f"duplicate rule id {rule.rule_id}")
        self._rules[rule.rule_id] = rule
        return rule_class

    def get(self, rule_id: str) -> Rule:
        """Find a rule by id, ignoring case ('qk001' works)."""
        try:
            return self._rules[rule_id.strip().upper()]
        except KeyError:
            raise ValueError(f"unknown rule {rule_id!r}") from None

    def all(self) -> list[Rule]:
        """Every rule, sorted by id."""
        return [self._rules[key] for key in sorted(self._rules)]


# The shared registry the real rules will join from Day 7 onward.
registry = RuleRegistry()