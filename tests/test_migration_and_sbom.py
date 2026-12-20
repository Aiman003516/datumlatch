"""Tests for ROS 2 Humble -> Jazzy/Lyrical migration verification (PRO-MIG001) and workspace SPDX 2.3 SBOM."""

import json
from pathlib import Path

from datumlatch.scanner import scan_workspace
from datumlatch.workspace_sbom import build_workspace_spdx_sbom, write_workspace_spdx_sbom


def test_detects_twist_vs_twist_stamped_endpoint_and_yaml_drift(tmp_path: Path) -> None:
    """Catch Humble->Jazzy/Lyrical Twist vs TwistStamped cmd_vel endpoint conflict and YAML boolean conflict."""
    (tmp_path / "src").mkdir()
    (tmp_path / "config").mkdir()

    (tmp_path / "src" / "nav_pub.cpp").write_text(
        """
void NavPub::init() {
  cmd_pub_ = create_publisher<geometry_msgs::msg::TwistStamped>("cmd_vel", 10);
}
""",
        encoding="utf-8",
    )
    (tmp_path / "src" / "base_sub.cpp").write_text(
        """
void BaseSub::init() {
  cmd_sub_ = create_subscription<geometry_msgs::msg::Twist>("cmd_vel", 10, cb);
}
""",
        encoding="utf-8",
    )
    (tmp_path / "config" / "controllers.yaml").write_text(
        """
controller_manager:
  ros__parameters:
    diff_drive_controller:
      type: diff_drive_controller/DiffDriveController
diff_drive_controller:
  ros__parameters:
    use_stamped_vel: true
""",
        encoding="utf-8",
    )
    (tmp_path / "config" / "nav2.yaml").write_text(
        """
controller_server:
  ros__parameters:
    enable_stamped_cmd_vel: false
""",
        encoding="utf-8",
    )

    rep = scan_workspace(tmp_path)
    mig = [f for f in rep.findings if f.rule_id == "PRO-MIG001"]
    assert len(mig) == 2


def test_lyrical_explicit_yaml_type_tags_and_matched_stamped_vel_clean(tmp_path: Path) -> None:
    """Explicit Lyrical YAML tags (!!float 10, !!str on) and matched TwistStamped pass cleanly with 0 FPs."""
    (tmp_path / "pkg" / "src").mkdir(parents=True)
    (tmp_path / "pkg" / "config").mkdir()
    (tmp_path / "pkg" / "package.xml").write_text("<package><name>amr_nav</name></package>", encoding="utf-8")

    (tmp_path / "pkg" / "src" / "ctrl.cpp").write_text(
        """
void Ctrl::init() {
  rate_ = declare_parameter<double>("loop_rate", 10.0);
  label_ = declare_parameter<std::string>("mode_label", "on");
  sub_ = create_subscription<geometry_msgs::msg::TwistStamped>("cmd_vel", 10, cb);
}
""",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "src" / "teleop.cpp").write_text(
        """
void Teleop::init() {
  pub_ = create_publisher<geometry_msgs::msg::TwistStamped>("cmd_vel", 10);
}
""",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "config" / "params.yaml").write_text(
        """
ctrl:
  ros__parameters:
    loop_rate: !!float 10
    mode_label: !!str on
    enable_stamped_cmd_vel: true
diff_drive_controller:
  ros__parameters:
    use_stamped_vel: true
""",
        encoding="utf-8",
    )

    rep = scan_workspace(tmp_path)
    assert rep.findings == []


def test_workspace_spdx_sbom_scans_package_xml_and_pyproject(tmp_path: Path) -> None:
    """`build_workspace_spdx_sbom` discovers package.xml + pyproject.toml dependencies into valid SPDX 2.3 JSON."""
    pkg = tmp_path / "mobile_robot"
    pkg.mkdir()
    (pkg / "package.xml").write_text(
        """
<package format="3">
  <name>mobile_robot</name>
  <version>1.2.3</version>
  <license>Apache-2.0</license>
  <depend>rclcpp</depend>
  <exec_depend>nav2_bringup</exec_depend>
</package>
""",
        encoding="utf-8",
    )
    (pkg / "pyproject.toml").write_text(
        """
[project]
name = "mobile_robot_tools"
dependencies = ["numpy>=1.26.0", "pyyaml>=6.0"]
""",
        encoding="utf-8",
    )

    doc = build_workspace_spdx_sbom(tmp_path, commit_sha="abc12345")
    assert doc["spdxVersion"] == "SPDX-2.3"
    assert doc["dataLicense"] == "CC0-1.0"
    names = {p["name"] for p in doc["packages"]}
    assert {"mobile_robot", "rclcpp", "nav2_bringup", "numpy", "pyyaml"}.issubset(names)

    out_path = write_workspace_spdx_sbom(tmp_path, tmp_path / "out" / "ws.spdx.json")
    loaded = json.loads(out_path.read_text(encoding="utf-8"))
    assert loaded["spdxVersion"] == "SPDX-2.3"


def test_pro_mig001_jazzy_omitted_use_stamped_vel_and_dual_publisher_guard(tmp_path: Path) -> None:
    """Detect Jazzy DiffDriveController (omitting use_stamped_vel) vs enable_stamped_cmd_vel=false and skip dual-pub nodes."""
    (tmp_path / "src").mkdir()
    (tmp_path / "config").mkdir()

    # Single node registering both Twist and TwistStamped behind runtime flag must NOT false-positive
    (tmp_path / "src" / "dual_nav.cpp").write_text(
        """
void DualNav::init() {
  if (stamped_) pub_s_ = create_publisher<geometry_msgs::msg::TwistStamped>("cmd_vel_smoothed", 10);
  else pub_ = create_publisher<geometry_msgs::msg::Twist>("cmd_vel_smoothed", 10);
}
void DualNav::sub_init() {
  sub_ = create_subscription<geometry_msgs::msg::Twist>("cmd_vel_smoothed", 10, cb);
}
""",
        encoding="utf-8",
    )
    (tmp_path / "config" / "controllers.yaml").write_text(
        """
controller_manager:
  ros__parameters:
    diff_drive_controller:
      type: diff_drive_controller/DiffDriveController
diff_drive_controller:
  ros__parameters:
    wheel_radius: 0.1
""",
        encoding="utf-8",
    )
    (tmp_path / "config" / "nav2.yaml").write_text(
        """
velocity_smoother:
  ros__parameters:
    enable_stamped_cmd_vel: false
""",
        encoding="utf-8",
    )

    rep = scan_workspace(tmp_path)
    mig = [f for f in rep.findings if f.rule_id == "PRO-MIG001"]
    assert len(mig) == 1
    assert "enable_stamped_cmd_vel: true" in mig[0].suggestion
    assert "use_stamped_vel: true" not in mig[0].suggestion


def test_workspace_sbom_normalizes_licenses_dedups_and_links_siblings(tmp_path: Path) -> None:
    """SPDX SBOM sets copyrightText, deduplicates DEPENDS_ON, normalizes ROS licenses, and links sibling packages."""
    pkg_a = tmp_path / "my_msgs"
    pkg_b = tmp_path / "my_bringup"
    pkg_a.mkdir()
    pkg_b.mkdir()
    (pkg_a / "package.xml").write_text(
        "<package><name>my_msgs</name><version>1.0.0</version><license>TODO: fix</license></package>",
        encoding="utf-8",
    )
    (pkg_b / "package.xml").write_text(
        """
<package format="3">
  <name>my_bringup</name>
  <version>1.0.0</version>
  <license>BSD</license>
  <build_depend>my_msgs</build_depend>
  <exec_depend>my_msgs</exec_depend>
  <build_depend>rclcpp</build_depend>
  <exec_depend>rclcpp</exec_depend>
</package>
""",
        encoding="utf-8",
    )
    doc = build_workspace_spdx_sbom(tmp_path)
    pkgs_by_name = {p["name"]: p for p in doc["packages"]}
    assert pkgs_by_name["my_msgs"]["licenseDeclared"] == "NOASSERTION"
    assert pkgs_by_name["my_bringup"]["licenseDeclared"] == "BSD-3-Clause"
    assert all("copyrightText" in p for p in doc["packages"])
    # Sibling package `my_msgs` must not spawn duplicate `SPDXRef-ROSDep-my-msgs`
    assert not any(p["SPDXID"] == "SPDXRef-ROSDep-my-msgs" for p in doc["packages"])
    rels = [(r["spdxElementId"], r["relationshipType"], r["relatedSpdxElement"]) for r in doc["relationships"]]
    assert rels.count(("SPDXRef-ROS-my-bringup", "DEPENDS_ON", "SPDXRef-ROSDep-rclcpp")) == 1
    assert rels.count(("SPDXRef-ROS-my-bringup", "DEPENDS_ON", "SPDXRef-ROS-my-msgs")) == 1


def test_pro_mig001_remaps_and_relative_distro_isolation(tmp_path: Path) -> None:
    """Remaps bridge Twist vs TwistStamped and ancestor folder names do not shadow relative distro splits."""
    ws = tmp_path / "humble" / "workspace"
    (ws / "src").mkdir(parents=True)
    (ws / "launch").mkdir()
    (ws / "config" / "jazzy").mkdir(parents=True)
    (ws / "config" / "humble").mkdir(parents=True)

    (ws / "src" / "pub.cpp").write_text(
        'void Pub::init() { pub_ = create_publisher<geometry_msgs::msg::TwistStamped>("nav_vel", 10); }\n',
        encoding="utf-8",
    )
    (ws / "src" / "sub.cpp").write_text(
        'void Sub::init() { sub_ = create_subscription<geometry_msgs::msg::Twist>("cmd_vel_nav", 10, cb); }\n',
        encoding="utf-8",
    )
    (ws / "launch" / "bridge.launch.py").write_text(
        """
from launch_ros.actions import Node
def generate_launch_description():
    return [Node(package="p", executable="e", remappings=[("nav_vel", "cmd_vel_nav")])]
""",
        encoding="utf-8",
    )
    # Separate humble/ and jazzy/ YAML subdirectories under an ancestor named humble/ must remain isolated
    (ws / "config" / "jazzy" / "controllers.yaml").write_text(
        "diff_drive_controller:\n  ros__parameters:\n    use_stamped_vel: true\n",
        encoding="utf-8",
    )
    (ws / "config" / "humble" / "nav2.yaml").write_text(
        "controller_server:\n  ros__parameters:\n    enable_stamped_cmd_vel: false\n",
        encoding="utf-8",
    )

    rep = scan_workspace(ws)
    mig = [f for f in rep.findings if f.rule_id == "PRO-MIG001"]
    assert len(mig) == 1
    assert "cmd_vel_nav" in mig[0].message


def test_workspace_sbom_preserves_extras_version_and_strict_spdx_fallback(tmp_path: Path) -> None:
    """Extras `[all]` must not drop version constraints and invalid licenses fall back to NOASSERTION."""
    pkg = tmp_path / "ext_pkg"
    pkg.mkdir()
    (pkg / "package.xml").write_text(
        "<package><name>ext_pkg</name><version>0.1.0</version><license>Commercial</license></package>",
        encoding="utf-8",
    )
    (pkg / "pyproject.toml").write_text(
        '[project]\nname = "ext_tools"\ndependencies = ["typer[all]>=0.12.0"]\n',
        encoding="utf-8",
    )
    doc = build_workspace_spdx_sbom(tmp_path)
    by_name = {p["name"]: p for p in doc["packages"]}
    assert by_name["ext_pkg"]["licenseDeclared"] == "NOASSERTION"
    assert by_name["typer"]["versionInfo"] == ">=0.12.0"

