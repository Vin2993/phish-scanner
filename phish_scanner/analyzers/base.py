"""
Base class for all email analyzers.
"""

from abc import ABC, abstractmethod


class BaseAnalyzer(ABC):
    """Abstract base class for email analysis modules."""

    name = "BaseAnalyzer"
    description = ""

    @abstractmethod
    def analyze(self, email_data):
        """
        Analyse email data and return a list of finding dictionaries.

        Each finding should contain:
            - analyzer: str (analyzer name)
            - severity: str (info, low, medium, high, critical)
            - indicator: str (what was found)
            - description: str (human-readable explanation)
            - evidence: str (the raw data that triggered the finding)
            - score: int (0-100 contribution to overall phishing score)
        """
        pass
