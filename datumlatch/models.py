"""Core data models for DatumLatch contract verification and compliance evidence."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Set, Tuple


class Severity(str, Enum):
    """Severity levels ordered from highest runtime risk to lowest."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ContractDomain(str, Enum):
    """System-integration contract verification domains."""

    DDS_QOS = "dds_qos"
    LAUNCH_YAML = "launch_yaml"
    URDF_CONTRACT = "urdf_contract"
    ROS2_CONTROL = "ros2_control"
    PARAMETER_TYPE = "parameter_type"
    NAMESPACE = "namespace"
    MIGRATION = "migration"


class Reliability(str, Enum):
    """DDS reliability policy."""

    RELIABLE = "reliable"
    BEST_EFFORT = "best_effort"
    UNKNOWN = "unknown"


class Durability(str, Enum):
    """DDS durability policy."""

    TRANSIENT_LOCAL = "transient_local"
    VOLATILE = "volatile"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class QoSProfileSpec:
    """Normalized static representation of a ROS 2 / DDS QoS profile."""

    reliability: Reliability = Reliability.RELIABLE
    durability: Durability = Durability.VOLATILE
    depth: Optional[int] = 10
    is_clock_qos: bool = False
    is_latched_on_change: bool = False
    qos_overridable: bool = False
    source_expr: str = ""


@dataclass(frozen=True)
class EndpointContract:
    """Extracted ROS 2 publisher or subscriber contract."""

    role: str  # "publisher" | "subscriber"
    topic: str
    resolved_topic: str
    msg_type: str
    qos: QoSProfileSpec
    file_path: str
    line: int
    package_name: str = ""
    class_or_node: str = ""


@dataclass(frozen=True)
class DeclaredParamSpec:
    """Extracted C++, Python, or generate_parameter_library node parameter declaration."""

    name: str
    param_type: str  # "double" | "int" | "bool" | "string" | "unknown"
    file_path: str
    line: int
    package_name: str = ""
    class_or_node: str = ""


@dataclass(frozen=True)
class LaunchNodeContract:
    """Extracted ROS 2 node invocation from a launch file."""

    package: str
    executable: str
    node_name: str
    namespace: str
    param_files: Tuple[str, ...] = ()
    remappings: Tuple[Tuple[str, str], ...] = ()
    rewritten_yaml: bool = False
    file_path: str = ""
    line: int = 1


@dataclass(frozen=True)
class URDFTopology:
    """Extracted URDF/Xacro link, joint, and ros2_control hardware interface surface."""

    links: Set[str] = field(default_factory=set)
    joints: Set[str] = field(default_factory=set)
    joint_edges: List[Tuple[str, str, str]] = field(default_factory=list)
    source_files: List[str] = field(default_factory=list)
    links_by_package: Dict[str, Set[str]] = field(default_factory=dict)
    joints_by_package: Dict[str, Set[str]] = field(default_factory=dict)
    ros2_control_joints: Set[str] = field(default_factory=set)
    ros2_control_command_interfaces: Dict[str, Set[str]] = field(default_factory=dict)
    ros2_control_state_interfaces: Dict[str, Set[str]] = field(default_factory=dict)
    ros2_control_gpio_interfaces: Dict[str, Set[str]] = field(default_factory=dict)
    ros2_control_sensors: Set[str] = field(default_factory=set)
    has_external_xacro_includes: bool = False
    external_xacro_packages: Set[str] = field(default_factory=set)

    @property
    def has_urdf(self) -> bool:
        return bool(self.source_files)


@dataclass(frozen=True)
class ContractFinding:
    """Deterministic cross-file contract violation with traceability reference."""

    rule_id: str
    severity: Severity
    domain: ContractDomain
    file_path: str
    line: int
    message: str
    suggestion: str
    snippet: str = ""
    peer_location: str = ""
    compliance_clauses: Tuple[str, ...] = ()
    suppressed_by: str = ""


@dataclass
class ProScanReport:
    """Aggregated result of a DatumLatch workspace contract scan."""

    root_path: str
    files_scanned: int
    urdf: URDFTopology
    endpoints_analyzed: int = 0
    launch_nodes_analyzed: int = 0
    findings: List[ContractFinding] = field(default_factory=list)
    suppressed_findings: List[ContractFinding] = field(default_factory=list)
    scanned_file_hashes: Dict[str, str] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    parse_errors: List[str] = field(default_factory=list)

    @property
    def blocking_count(self) -> int:
        return sum(1 for f in self.findings if f.severity in (Severity.CRITICAL, Severity.HIGH))

    def summary_by_severity(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts
