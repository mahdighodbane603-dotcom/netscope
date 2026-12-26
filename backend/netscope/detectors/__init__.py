"""Detection rules. Each module covers one kind of alert and explains itself."""

from netscope.detectors.arp_spoof import ArpSpoofDetector
from netscope.detectors.base import Detector
from netscope.detectors.behaviour import BehaviourDetector
from netscope.detectors.new_device import NewDeviceDetector, lan_identity
from netscope.detectors.port_scan import PortScanDetector
from netscope.detectors.rules import Rule, RuleDetector
from netscope.detectors.suspicious_dns import SuspiciousDnsDetector
from netscope.detectors.traffic_spike import TrafficSpikeDetector

__all__ = [
    "ArpSpoofDetector",
    "BehaviourDetector",
    "Detector",
    "NewDeviceDetector",
    "PortScanDetector",
    "Rule",
    "RuleDetector",
    "SuspiciousDnsDetector",
    "TrafficSpikeDetector",
    "lan_identity",
]
