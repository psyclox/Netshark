
from abc import ABC, abstractmethod

class AnomalyDetector(ABC):
    def __init__(self, logger):
        self.logger = logger
        self.name = "BaseDetector"

    @abstractmethod
    def process_packet(self, packet):
        """
        Process a single packet and return True if anomaly detected, False otherwise.
        """
        pass
