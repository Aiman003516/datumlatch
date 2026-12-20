"""Tests for static cross-node DDS QoS contract verification."""

from pathlib import Path

import pytest

from datumlatch.models import Severity
from datumlatch.scanner import scan_workspace


def test_detects_latched_on_change_vs_volatile_subscriber(tmp_path: Path) -> None:
    """Reproduces the exact UR GPIOController (qos_latched + try_publish_on_change) vs RobotStateHelper VOLATILE bug."""
    (tmp_path / "pkg" / "config").mkdir(parents=True)
    (tmp_path / "pkg" / "src").mkdir(parents=True)
    (tmp_path / "pkg" / "package.xml").write_text("<package><name>ur_ctrl</name></package>", encoding="utf-8")

    (tmp_path / "pkg" / "config" / "controllers.yaml").write_text(
        """
controller_manager:
  ros__parameters:
    io_and_status_controller:
      type: ur_controllers/GPIOController
""",
        encoding="utf-8",
    )

    (tmp_path / "pkg" / "src" / "gpio_controller.cpp").write_text(
        """
namespace ur_controllers {
void GPIOController::on_configure() {
  auto qos_latched = rclcpp::SystemDefaultsQoS();
  qos_latched.transient_local();
  qos_latched.reliable();
  robot_mode_pub_ = get_node()->create_publisher<ur_dashboard_msgs::msg::RobotMode>("~/robot_mode", qos_latched);
  program_state_pub_ = get_node()->create_publisher<std_msgs::msg::Bool>("~/robot_program_running", qos_latched);
}
void GPIOController::publishState() {
  try_publish_on_change(*robot_mode_pub_, msg_, &Msg::mode, val);
  try_publish_on_change(*program_state_pub_, bmsg_, &Bool::data, flag);
}
}
""",
        encoding="utf-8",
    )

    (tmp_path / "pkg" / "src" / "robot_state_helper.cpp").write_text(
        """
namespace ur_driver {
RobotStateHelper::RobotStateHelper() {
  robot_mode_sub_ = create_subscription<ur_dashboard_msgs::msg::RobotMode>(
      "io_and_status_controller/robot_mode", rclcpp::SensorDataQoS(), cb1);
  program_running_sub_ = create_subscription<std_msgs::msg::Bool>(
      "io_and_status_controller/robot_program_running", 1, cb2);
}
}
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    rules = [f.rule_id for f in report.findings]
    assert "PRO-QOS002" in rules
    assert len([f for f in report.findings if f.rule_id == "PRO-QOS002"]) == 2
    assert report.blocking_count == 2


def test_allows_matched_transient_local_subscriber(tmp_path: Path) -> None:
    """Matching `.transient_local().reliable()` subscriber on latched-on-change publisher passes cleanly."""
    (tmp_path / "pkg" / "src").mkdir(parents=True)
    (tmp_path / "pkg" / "package.xml").write_text("<package><name>rosbot_utils</name></package>", encoding="utf-8")

    (tmp_path / "pkg" / "src" / "mux.cpp").write_text(
        """
void MuxNode::init() {
  auto qos = rclcpp::QoS(rclcpp::KeepLast(1)).transient_local().reliable();
  source_pub_ = create_publisher<std_msgs::msg::String>("twist_mux_controller/source", qos);
  try_publish_on_change(*source_pub_, msg_, &String::data, src);
}
""",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "src" / "anim.cpp").write_text(
        """
void AnimNode::init() {
  source_sub_ = create_subscription<std_msgs::msg::String>(
      "twist_mux_controller/source",
      rclcpp::QoS(rclcpp::KeepLast(1)).transient_local().reliable(),
      cb);
}
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    assert report.findings == []


def test_detects_best_effort_pub_vs_reliable_sub_cpp_and_python(tmp_path: Path) -> None:
    """DDS RxO Reliability mismatch (BEST_EFFORT pub vs RELIABLE sub) emits PRO-QOS001 CRITICAL."""
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "imu_pub.cpp").write_text(
        """
void ImuNode::init() {
  pub_ = create_publisher<sensor_msgs::msg::Imu>("imu/data", rclcpp::SensorDataQoS());
}
""",
        encoding="utf-8",
    )
    (tmp_path / "src" / "ekf_sub.py").write_text(
        """
from rclpy.qos import QoSProfile, ReliabilityPolicy
class EkfNode:
    def __init__(self):
        q = QoSProfile(reliability=ReliabilityPolicy.RELIABLE, depth=10)
        self.sub = self.create_subscription(Imu, "imu/data", self.cb, q)
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    assert any(f.rule_id == "PRO-QOS001" and f.severity == Severity.CRITICAL for f in report.findings)


def test_detects_fastdds_xml_qos_conflict(tmp_path: Path) -> None:
    """FastDDS / CycloneDDS XML profile with BEST_EFFORT writer & RELIABLE reader triggers PRO-QOS005."""
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "dds_profiles.xml").write_text(
        """
<profiles>
  <data_writer profile_name="lidar_pub">
    <topic><name>/scan</name></topic>
    <qos><reliability><kind>BEST_EFFORT</kind></reliability></qos>
  </data_writer>
  <data_reader profile_name="nav_sub">
    <topic><name>/scan</name></topic>
    <qos><reliability><kind>RELIABLE</kind></reliability></qos>
  </data_reader>
</profiles>
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    assert any(f.rule_id == "PRO-QOS005" and f.severity == Severity.CRITICAL for f in report.findings)


def test_detects_generic_inline_state_change_latched_publisher(tmp_path: Path) -> None:
    """Generalized structural guard detects `if (cur != prev) pub->publish(...)` without any special helper name."""
    (tmp_path / "pkg" / "src").mkdir(parents=True)
    (tmp_path / "pkg" / "src" / "state_pub.cpp").write_text(
        """
void StateNode::init() {
  state_pub_ = create_publisher<std_msgs::msg::String>(
      "system/state", rclcpp::QoS(1).transient_local().reliable());
}
void StateNode::tick() {
  if (cur_state_ != prev_state_) {
    state_pub_->publish(msg_);
    prev_state_ = cur_state_;
  }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "src" / "monitor_sub.cpp").write_text(
        """
void MonitorNode::init() {
  sub_ = create_subscription<std_msgs::msg::String>(
      "system/state", rclcpp::SystemDefaultsQoS(), cb);
}
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    assert any(f.rule_id == "PRO-QOS002" for f in report.findings)


def test_discovers_custom_rclcpp_qos_subclass_presets(tmp_path: Path) -> None:
    """Custom `class ... : public rclcpp::QoS` subclasses (e.g. Nav2 LatchedPublisherQoS) resolve without FPs."""
    (tmp_path / "include").mkdir()
    (tmp_path / "src").mkdir()
    (tmp_path / "include" / "custom_qos.hpp").write_text(
        """
class CustomLatchedQoS : public rclcpp::QoS {
public:
  CustomLatchedQoS() : rclcpp::QoS(rclcpp::KeepLast(1)) {
    this->reliable();
    this->transient_local();
  }
};
""",
        encoding="utf-8",
    )
    (tmp_path / "src" / "pub.cpp").write_text(
        """
void PubNode::init() {
  pub_ = create_publisher<geometry_msgs::msg::PoseStamped>("amcl_pose", CustomLatchedQoS());
}
""",
        encoding="utf-8",
    )
    (tmp_path / "src" / "sub.py").write_text(
        """
from rclpy.qos import QoSProfile, DurabilityPolicy
class SubNode:
    def __init__(self):
        q = QoSProfile(durability=DurabilityPolicy.TRANSIENT_LOCAL, depth=1)
        self.sub = self.create_subscription(PoseStamped, "amcl_pose", self.cb, q)
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    assert report.findings == []


def test_threshold_identifier_does_not_false_trigger_on_change_guard(tmp_path: Path) -> None:
    """Identifiers like `mark_threshold_` must not match `old` in on-change publisher detection."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "voxel.cpp").write_text(
        """
void Voxel::init() {
  voxel_pub_ = create_publisher<std_msgs::msg::String>("voxel_grid", rclcpp::QoS(1).transient_local().reliable());
}
void Voxel::updateBounds() {
  if (markVoxelInMap(mx, my, mz, mark_threshold_)) {
    score++;
  }
  if (publish_voxel_) {
    voxel_pub_->publish(msg);
  }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "src" / "viewer.cpp").write_text(
        """
void Viewer::init() {
  sub_ = create_subscription<std_msgs::msg::String>("voxel_grid", rclcpp::SystemDefaultsQoS(), cb);
}
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    assert not any(f.rule_id == "PRO-QOS002" for f in report.findings)


def test_multiline_cpp_qos_chained_order_and_py_kwargs(tmp_path: Path) -> None:
    """Multiline chained C++ QoS overrides and Python qos_profile kwargs must parse accurately."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "multi.cpp").write_text(
        """
void Pub::init() {
  auto qos = rclcpp::QoS(5)
    .reliable()
    .best_effort();
  pub_ = create_publisher<sensor_msgs::msg::Imu>("imu", qos);
}
""",
        encoding="utf-8",
    )
    (tmp_path / "src" / "sub.py").write_text(
        """
from rclpy.qos import QoSProfile, ReliabilityPolicy
class Sub:
    def __init__(self):
        q = QoSProfile(reliability=ReliabilityPolicy.RELIABLE, depth=10)
        self.sub = self.create_subscription(msg_type=Imu, topic="imu", callback=self.cb, qos_profile=q)
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    assert any(f.rule_id == "PRO-QOS001" for f in report.findings)


def test_cyclonedds_allow_multicast_false_without_peers(tmp_path: Path) -> None:
    """CycloneDDS AllowMulticast=false with no Discovery Peers blocks discovery (PRO-QOS005)."""
    (tmp_path / "config").mkdir()
    bad_xml = tmp_path / "config" / "cyclonedds_bad.xml"
    bad_xml.write_text(
        """
<CycloneDDS>
  <Domain id="any">
    <General>
      <AllowMulticast>false</AllowMulticast>
    </General>
  </Domain>
</CycloneDDS>
""",
        encoding="utf-8",
    )
    report_bad = scan_workspace(tmp_path)
    assert any(f.rule_id == "PRO-QOS005" and "AllowMulticast" in f.message for f in report_bad.findings)

    bad_xml.write_text(
        """
<CycloneDDS>
  <Domain id="any">
    <General>
      <AllowMulticast>false</AllowMulticast>
    </General>
    <Discovery>
      <Peers>
        <Peer address="192.168.1.10"/>
      </Peers>
    </Discovery>
  </Domain>
</CycloneDDS>
""",
        encoding="utf-8",
    )
    report_ok = scan_workspace(tmp_path)
    assert report_ok.findings == []


def test_tree_sitter_function_local_qos_and_nested_templates_and_msg_type_isolation(tmp_path: Path) -> None:
    """Function B QoS mutations must never corrupt Function A, nested TypeAdapter templates parse cleanly, and mismatched msg_types don't pair."""
    (tmp_path / "pkg" / "src").mkdir(parents=True)
    (tmp_path / "pkg" / "package.xml").write_text("<package><name>ts_pkg</name></package>", encoding="utf-8")

    (tmp_path / "pkg" / "src" / "nodes.cpp").write_text(
        """
void Node::fnA() {
  auto qos = rclcpp::SystemDefaultsQoS();
  pub_a_ = create_publisher<rclcpp::TypeAdapter<std::string, std_msgs::msg::String>>("typed/topic", qos);
}
void Node::fnB() {
  auto qos = rclcpp::SystemDefaultsQoS();
  qos.best_effort();
  pub_b_ = create_publisher<std_msgs::msg::Int32>("typed/topic", qos);
}
void Node::subFn() {
  sub_a_ = create_subscription<std_msgs::msg::String>("typed/topic", rclcpp::SystemDefaultsQoS(), cb);
}
""",
        encoding="utf-8",
    )
    report = scan_workspace(tmp_path)
    assert not any(f.rule_id == "PRO-QOS001" for f in report.findings)


def test_open_scan_workspace_works_unconditionally_even_with_legacy_env(monkeypatch, tmp_path: Path) -> None:
    """Open-source Apache-2.0 scanner runs without license walls even if legacy container env flags are set."""
    monkeypatch.setenv("DATUMLATCH_CONTAINER_ENFORCED", "1")
    report = scan_workspace(tmp_path)
    assert report.findings == []


def test_cpp_brace_init_keep_last_and_specialized_qos_presets(tmp_path: Path) -> None:
    """Brace-init `rclcpp::QoS qos{10}`, `KeepLast(10)`, `SensorDataQoS qos{5}`, and custom subclass ctors preserve semantics."""
    (tmp_path / "pkg" / "src").mkdir(parents=True)
    (tmp_path / "pkg" / "package.xml").write_text("<package><name>ctor_pkg</name></package>", encoding="utf-8")

    (tmp_path / "pkg" / "src" / "custom_qos.hpp").write_text(
        """
class CustomLatchedQoS : public rclcpp::QoS {
public:
  CustomLatchedQoS() : rclcpp::QoS(rclcpp::KeepLast(1)) {
    reliable();
    transient_local();
  }
};
""",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "src" / "pub_and_sub.cpp").write_text(
        """
void Node::init() {
  // 1) Brace-init SensorDataQoS qos{5}; must retain BEST_EFFORT (PRO-QOS001 vs RELIABLE subscriber)
  rclcpp::SensorDataQoS sensor_qos{5};
  scan_pub_ = create_publisher<sensor_msgs::msg::LaserScan>("scan", sensor_qos);

  rclcpp::QoS sub_qos{rclcpp::KeepLast(10)};
  sub_qos.reliable();
  scan_sub_ = create_subscription<sensor_msgs::msg::LaserScan>("scan", sub_qos, cb);

  // 2) Brace-init plain rclcpp::QoS qos{10}; + CustomLatchedQoS default ctor must NOT false-trigger
  rclcpp::QoS latched_sub{10};
  latched_sub.transient_local();
  CustomLatchedQoS latched_pub;
  state_pub_ = create_publisher<std_msgs::msg::Bool>("state", latched_pub);
  state_sub_ = create_subscription<std_msgs::msg::Bool>("state", latched_sub, cb);
}
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    qos1 = [f for f in report.findings if f.rule_id == "PRO-QOS001"]
    assert len(qos1) == 1, f"Expected SensorDataQoS qos{{5}} BEST_EFFORT vs RELIABLE mismatch, got: {report.findings}"
    assert "scan" in qos1[0].message
    assert not any(f.rule_id == "PRO-QOS002" for f in report.findings)


def test_python_node_class_no_duplicate_endpoints_or_phantom_qos_and_cpp_backslash(tmp_path: Path) -> None:
    """Nested Python Node methods must emit exactly one endpoint per call, with zero phantom default QoS."""
    from datumlatch.dds_qos_contract import extract_python_endpoints, strip_cpp_comments

    (tmp_path / "pkg" / "src").mkdir(parents=True)
    (tmp_path / "pkg" / "launch").mkdir(parents=True)
    (tmp_path / "pkg" / "package.xml").write_text("<package><name>py_qos_pkg</name></package>", encoding="utf-8")

    py_node = tmp_path / "pkg" / "src" / "state_node.py"
    py_node.write_text(
        """
from rclpy.node import Node
from rclpy.qos import QoSProfile, DurabilityPolicy, ReliabilityPolicy, qos_profile_sensor_data

class StatePubNode(Node):
    def __init__(self):
        super().__init__('state_node')
        latched_qos: QoSProfile = QoSProfile(durability=DurabilityPolicy.TRANSIENT_LOCAL, depth=1)
        self.pub = self.create_publisher(String, '/mode', latched_qos)
        self.sub = self.create_subscription(String, 'mode', self.cb, latched_qos)
        self.sensor_sub = self.create_subscription(LaserScan, 'scan', self.cb, qos_profile_sensor_data)
""",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "src" / "scan_pub.cpp").write_text(
        """
void ScanPub::init() {
  pub_ = create_publisher<sensor_msgs::msg::LaserScan>("scan", rclcpp::SensorDataQoS());
}
""",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "launch" / "app.launch.py").write_text(
        """
def generate_launch_description():
    return LaunchDescription([PushRosNamespace('r1'), Node(package='py_qos_pkg', executable='state_node')])
""",
        encoding="utf-8",
    )

    eps = extract_python_endpoints(py_node)
    assert len(eps) == 3, f"Expected exactly 3 Python endpoints (no 3x ast.walk duplication), got {len(eps)}: {eps}"
    assert eps[0].qos.durability.value == "transient_local"
    assert eps[2].qos.reliability.value == "best_effort"

    report = scan_workspace(tmp_path)
    # 3 from py + 1 from cpp = 4 total; 0 PRO-QOS001 (scan BEST_EFFORT matched!) and only 1 PRO-LC006
    assert report.endpoints_analyzed == 4
    assert not any(f.rule_id in ("PRO-QOS001", "PRO-QOS002", "PRO-QOS003") for f in report.findings), report.findings
    lc6 = [f for f in report.findings if f.rule_id == "PRO-LC006"]
    assert len(lc6) == 1, f"Expected exactly 1 PRO-LC006 finding, got {lc6}"

    # Verify strip_cpp_comments handles escaped backslashes, '\"', C++14 0xFF'AA, u8/L prefixes, and R"delim(...)delim"
    stripped = strip_cpp_comments(
        [
            r'const char* p = "C:\\"; // real comment',
            "char q = '\"'; char16_t uq = u'\"'; // another comment",
            "int rate_hz = 1'000; int hex_mask = 0xFF'AA; /* block comment */ auto ok = 1;",
            'const char* r = R"pg(// keep "literal")pg"; auto u8s = u8R"(// keep u8)"; // strip raw tail',
            'const wchar_t* ws = LR"(// keep wide)"; // strip wide tail',
            'R"bad"("',
            'int kept_line = 1; // strip after rejected delim',
        ]
    )
    assert "//" not in stripped[0] and "//" not in stripped[1]
    assert 'p = "C:\\\\";' in stripped[0]
    assert "char16_t uq = u'\"';" in stripped[1]
    assert "/*" not in stripped[2] and "auto ok = 1;" in stripped[2] and "0xFF'AA" in stripped[2]
    assert 'R"pg(// keep "literal")pg"' in stripped[3]
    assert 'u8R"(// keep u8)"' in stripped[3] and "// strip raw tail" not in stripped[3]
    assert 'LR"(// keep wide)"' in stripped[4] and "// strip wide tail" not in stripped[4]
    assert "int kept_line = 1;" in stripped[6] and "// strip after rejected delim" not in stripped[6]


def test_open_polyrepo_scan_has_no_license_or_repo_cap(tmp_path: Path) -> None:
    """Multi-repo workspaces scan freely under Apache-2.0 without trial caps or seal flags."""
    (tmp_path / "repo_a" / ".git").mkdir(parents=True)
    (tmp_path / "repo_b" / ".git").mkdir(parents=True)
    (tmp_path / "repo_c" / ".git").mkdir(parents=True)
    report = scan_workspace(tmp_path)
    assert report.findings == []


def test_python_unrelated_if_mode_check_no_false_positive_qos002(tmp_path: Path) -> None:
    """An unrelated `if self.mode != 0:` in a Python node must not mark periodic TRANSIENT_LOCAL publishers as on-change."""
    (tmp_path / "pkg" / "nodes").mkdir(parents=True)
    (tmp_path / "pkg" / "package.xml").write_text("<package><name>py_nav</name></package>", encoding="utf-8")
    (tmp_path / "pkg" / "nodes" / "periodic_pub.py").write_text(
        """
from rclpy.qos import QoSProfile, DurabilityPolicy

class PeriodicPub:
    def __init__(self):
        q = QoSProfile(durability=DurabilityPolicy.TRANSIENT_LOCAL, depth=1)
        self.pub = self.create_publisher(String, "status", q)
        self.mode = 1

    def tick(self, msg):
        if self.mode != 0:
            self.ready = True
        self.pub.publish(msg)
""",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "nodes" / "sub.py").write_text(
        """
class PeriodicSub:
    def __init__(self):
        self.sub = self.create_subscription(String, "status", self.cb, 10)
""",
        encoding="utf-8",
    )
    rep = scan_workspace(tmp_path)
    assert not any(f.rule_id == "PRO-QOS002" for f in rep.findings)


def test_external_xacro_suspends_only_affected_package(tmp_path: Path) -> None:
    """An external `$(find realsense2_description)` in pkg_a must not silence PRO-LC003 / PRO-RC001 in pkg_b."""
    pkg_a = tmp_path / "pkg_a"
    (pkg_a / "urdf").mkdir(parents=True)
    (pkg_a / "package.xml").write_text("<package><name>pkg_a</name></package>", encoding="utf-8")
    (pkg_a / "urdf" / "cam.xacro").write_text(
        '<robot xmlns:xacro="http://www.ros.org/wiki/xacro">'
        '<xacro:include filename="$(find realsense2_description)/urdf/_d435.urdf.xacro"/>'
        "</robot>",
        encoding="utf-8",
    )

    pkg_b = tmp_path / "pkg_b"
    (pkg_b / "urdf").mkdir(parents=True)
    (pkg_b / "config").mkdir()
    (pkg_b / "package.xml").write_text("<package><name>pkg_b</name></package>", encoding="utf-8")
    (pkg_b / "urdf" / "arm.urdf").write_text(
        '<robot name="arm"><link name="base_link"/><link name="arm_link"/>'
        '<joint name="arm_joint" type="revolute"><parent link="base_link"/><child link="arm_link"/></joint>'
        "</robot>",
        encoding="utf-8",
    )
    (pkg_b / "config" / "nav.yaml").write_text(
        "nav:\n  ros__parameters:\n    base_frame_id: bogus_missing_frame\n",
        encoding="utf-8",
    )

    rep = scan_workspace(tmp_path)
    assert "pkg_a" in rep.urdf.external_xacro_packages
    assert "pkg_b" not in rep.urdf.external_xacro_packages
    assert any(f.rule_id == "PRO-LC003" and "bogus_missing_frame" in f.message for f in rep.findings)


def test_cpp_class_member_qos_isolation_and_python_enum_no_fp(tmp_path: Path) -> None:
    """C++ class_qos_vars must track member init/assign cleanly without leaking local `qos`, and Py enum != is no FP."""
    (tmp_path / "pkg" / "src").mkdir(parents=True)
    (tmp_path / "pkg" / "package.xml").write_text("<package><name>qos_cls</name></package>", encoding="utf-8")
    (tmp_path / "pkg" / "src" / "node.cpp").write_text(
        """
class DemoNode : public rclcpp::Node {
public:
  DemoNode() : member_qos_(rclcpp::SensorDataQoS()) {}
  void methodA() {
    auto qos = rclcpp::SensorDataQoS();
    sub_local_ = create_subscription<std_msgs::msg::Int32>("/sensor_a", qos, cb);
  }
  void methodB() {
    sub_member_ = create_subscription<std_msgs::msg::Int32>("/sensor_b", member_qos_, cb);
    // local `qos` from methodA must NOT leak into methodB; if referenced locally, stays default
  }
private:
  rclcpp::QoS member_qos_{10};
  rclcpp::Subscription<std_msgs::msg::Int32>::SharedPtr sub_local_, sub_member_;
};
class ReliablePub : public rclcpp::Node {
public:
  ReliablePub() {
    pub_b_ = create_publisher<std_msgs::msg::Int32>("/sensor_b", 10);
  }
};
""",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "src" / "enum_pub.py").write_text(
        """
from rclpy.qos import QoSProfile, DurabilityPolicy
class EnumNode:
    def __init__(self):
        q = QoSProfile(durability=DurabilityPolicy.TRANSIENT_LOCAL, depth=1)
        self.pub = self.create_publisher(String, "/mode_status", q)
    def tick(self, msg):
        if self.mode != Mode.DISABLED:
            self.pub.publish(msg)
""",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "src" / "enum_sub.py").write_text(
        """
class EnumSub:
    def __init__(self):
        self.sub = self.create_subscription(String, "/mode_status", self.cb, 10)
""",
        encoding="utf-8",
    )
    rep = scan_workspace(tmp_path)
    # Enum check `self.mode != Mode.DISABLED` must not trigger PRO-QOS002
    assert not any(f.rule_id == "PRO-QOS002" for f in rep.findings)
    # Verify Constructor initializer `member_qos_(SensorDataQoS)` works cleanly without crashing
    assert rep.endpoints_analyzed >= 5


def test_cpp_field_declaration_and_brace_ctor_detects_pro_qos001(tmp_path: Path) -> None:
    """In-class field_declaration and constructor brace-init `{SensorDataQoS()}` must propagate and fire PRO-QOS001."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "nodes.cpp").write_text(
        """
class BracedPub : public rclcpp::Node {
public:
  BracedPub() : ctor_qos_{rclcpp::SensorDataQoS()} {
    pub1_ = create_publisher<std_msgs::msg::String>("/field_qos_topic", field_qos_);
    pub2_ = create_publisher<std_msgs::msg::String>("/ctor_brace_topic", ctor_qos_);
  }
private:
  rclcpp::SensorDataQoS field_qos_;
  rclcpp::QoS ctor_qos_{10};
  rclcpp::Publisher<std_msgs::msg::String>::SharedPtr pub1_, pub2_;
};
class StrictSub : public rclcpp::Node {
public:
  StrictSub() {
    sub1_ = create_subscription<std_msgs::msg::String>("/field_qos_topic", 10, cb);
    sub2_ = create_subscription<std_msgs::msg::String>("/ctor_brace_topic", 10, cb);
  }
};
""",
        encoding="utf-8",
    )
    rep = scan_workspace(tmp_path)
    qos1 = [f for f in rep.findings if f.rule_id == "PRO-QOS001"]
    topics = {f.message for f in qos1}
    assert len(qos1) == 2
    assert any("field_qos_topic" in m for m in topics)
    assert any("ctor_brace_topic" in m for m in topics)


def test_bare_xml_c_ignore_comments_and_xacro_comment_header(tmp_path: Path) -> None:
    """Bare /* ... */ and <!-- ... --> ignores omit closing delimiters; leading Xacro comments parse cleanly."""
    (tmp_path / "src").mkdir()
    (tmp_path / "urdf").mkdir()
    (tmp_path / "src" / "c_ignore.cpp").write_text(
        """
void Pub::init() {
  pub_ = create_publisher<std_msgs::msg::String>("/bare_ignore", rclcpp::QoS(1).transient_local().reliable());
}
void Pub::cb() {
  if (msg.data != prev_data_) pub_->publish(msg);
}
void Sub::init() {
  /* datumlatch-ignore: PRO-QOS002 */
  sub_ = create_subscription<std_msgs::msg::String>("/bare_ignore", rclcpp::SystemDefaultsQoS(), cb);
}
""",
        encoding="utf-8",
    )
    (tmp_path / "urdf" / "robot.urdf.xacro").write_text(
        """<!-- note: uses <xacro:macro> internally -->
<robot name="testbot">
  <xacro:property name="p" value="arm_"/>
  <link name="base_link"/>
  <link name="${p}link"/>
</robot>
""",
        encoding="utf-8",
    )
    (tmp_path / "src" / "bare_xml_ignore.xml").write_text(
        """<!-- datumlatch-ignore: PRO-QOS005 -->
<profiles xmlns="http://www.eprosima.com/XMLSchemas/fastRTPS_Profiles">
  <data_writer profile_name="bare_xml_topic">
    <qos><reliability><kind>BEST_EFFORT</kind></reliability></qos>
  </data_writer>
</profiles>
""",
        encoding="utf-8",
    )
    rep = scan_workspace(tmp_path)
    assert rep.findings == []
    assert len(rep.suppressed_findings) == 1
    assert "*/" not in rep.suppressed_findings[0].suppressed_by
    assert ">" not in rep.suppressed_findings[0].suppressed_by
    assert rep.suppressed_findings[0].suppressed_by.startswith("inSource `datumlatch-ignore` at c_ignore.cpp:")
    assert "base_link" in rep.urdf.links

    # Verify direct scanner bare XML comment extraction produces zero trailing '>'
    from datumlatch.scanner import _extract_ignore_directives
    dirs = _extract_ignore_directives([tmp_path / "src" / "bare_xml_ignore.xml"])
    rules, reason = dirs[(str((tmp_path / "src" / "bare_xml_ignore.xml").resolve()), 1)]
    assert rules == {"PRO-QOS005"}
    assert ">" not in reason
    assert reason == "inSource `datumlatch-ignore` at bare_xml_ignore.xml:1"




