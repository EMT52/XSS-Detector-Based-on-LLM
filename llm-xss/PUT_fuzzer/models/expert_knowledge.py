"""Shared entry point for expert strategies in both LLM prompt branches."""

from typing import Dict, List


def select_expert_strategies(analysis: Dict) -> List[str]:
    """Select strategy texts from the future knowledge base using analysis evidence.

    Dynamic analysis includes ``context``; static analysis has no runtime context.
    Until the knowledge base is supplied, no strategy is selected.
    """
    return []


def format_expert_strategies(analysis: Dict) -> str:
    """Build the optional section shared by the dynamic and static prompts."""
    strategies = select_expert_strategies(analysis)
    if not strategies:
        return ""
    sections = [f"### 策略 {index}\n{strategy}" for index, strategy in enumerate(strategies, 1)]
    return "## 专家策略\n" + "\n\n".join(sections)
