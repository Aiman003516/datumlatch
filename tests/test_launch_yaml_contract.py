"""Tests for cross-file Launch <-> YAML <-> URDF <-> C++ parameter contracts."""

from pathlib import Path

from datumlatch.scanner import scan_workspace


def test_detects_undeclared_launch_arg_and_node_name_yaml_mismatch(tmp_path: Path) -> None:
    """Catch undeclared LaunchConfiguration (PRO-LC001) and Launch name vs YAML node key mismatch (PRO-LC002)."""
    (tmp_path / "launch").mkdir()
    (tmp_path / "config").mkdir()

    (tmp_path / "config" / "nav_params.yaml").write_text(
        """
wrong_node_name:
  ros__parameters:
    update_rate: 20.0
""",
        encoding="utf-8",
    )

    (tmp_path / "launch" / "bringup.launch.py").write_text(
        """
from launch import LaunchDescription
from launch.actions import DeclareLaunchArgument
from launch.substitutions import LaunchConfiguration
from launch_ros.actions import Node

def generate_launch_description():
    return LaunchDescription([
        DeclareLaunchArgument("robot_ip", default_value="10.0.0.1"),
        Node(
            package="demo_pkg",
            executable="nav_node",
            name="real_nav_node",
            parameters=["nav_params.yaml", {"ip": LaunchConfiguration("missing_arg")}],
        ),
    ])
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    rules = {f.rule_id for f in report.findings}
    assert "PRO-LC001" in rules
    assert "PRO-LC002" in rules


def test_detects_urdf_joint_typo_and_cpp_double_param_int_type_crash(tmp_path: Path) -> None:
    """Catch controller YAML joint mismatch against URDF (PRO-LC003) and YAML int for C++ double (PRO-LC004)."""
    (tmp_path / "urdf").mkdir()
    (tmp_path / "config").mkdir()
    (tmp_path / "src").mkdir()

    (tmp_path / "urdf" / "bot.urdf").write_text(
        """
<robot name="bot">
  <link name="base_link"/>
  <link name="left_wheel_link"/>
  <link name="right_wheel_link"/>
  <joint name="left_wheel_joint" type="continuous">
    <parent link="base_link"/><child link="left_wheel_link"/>
  </joint>
  <joint name="right_wheel_joint" type="continuous">
    <parent link="base_link"/><child link="right_wheel_link"/>
  </joint>
</robot>
""",
        encoding="utf-8",
    )

    (tmp_path / "src" / "ctrl.cpp").write_text(
        """
void Ctrl::init() {
  loop_rate_ = declare_parameter<double>("loop_rate", 50.0);
}
""",
        encoding="utf-8",
    )

    (tmp_path / "config" / "ctrl.yaml").write_text(
        """
diff_drive:
  ros__parameters:
    loop_rate: 50
    left_wheel_names: [left_wheel_jnt]
    right_wheel_names: [right_wheel_joint]
    base_frame_id: base_lnk
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    rules = {f.rule_id for f in report.findings}
    assert "PRO-LC003" in rules
    assert "PRO-LC004" in rules


def test_detects_root_slash_topic_blocking_push_ros_namespace(tmp_path: Path) -> None:
    """Hardcoded `/cmd_vel` inside a namespaced package triggers PRO-LC006."""
    (tmp_path / "my_bot" / "launch").mkdir(parents=True)
    (tmp_path / "my_bot" / "src").mkdir(parents=True)
    (tmp_path / "my_bot" / "package.xml").write_text("<package><name>my_bot</name></package>", encoding="utf-8")

    (tmp_path / "my_bot" / "launch" / "bot.launch.py").write_text(
        """
from launch import LaunchDescription
from launch_ros.actions import PushRosNamespace, Node

def generate_launch_description():
    return LaunchDescription([
        PushRosNamespace("robot1"),
        Node(package="my_bot", executable="driver"),
    ])
""",
        encoding="utf-8",
    )
    (tmp_path / "my_bot" / "src" / "driver.cpp").write_text(
        """
void Driver::init() {
  sub_ = create_subscription<geometry_msgs::msg::Twist>("/cmd_vel", 10, cb);
}
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    assert any(f.rule_id == "PRO-LC006" for f in report.findings)


def test_allows_launch_configuration_with_inline_default(tmp_path: Path) -> None:
    """LaunchConfiguration('x_pose', default='-2.0') without DeclareLaunchArgument is valid in ROS 2."""
    (tmp_path / "launch").mkdir()
    (tmp_path / "launch" / "sim.launch.py").write_text(
        """
from launch import LaunchDescription
from launch.substitutions import LaunchConfiguration
from launch_ros.actions import Node

def generate_launch_description():
    return LaunchDescription([
        Node(
            package="demo",
            executable="sim",
            parameters=[{"x": LaunchConfiguration("x_pose", default="-2.0")}],
        )
    ])
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    assert report.findings == []


def test_vector_bool_not_misclassified_and_ancestor_test_dir_not_skipped(tmp_path: Path) -> None:
    """Ancestor directory named `test` and `std::vector<bool>` parameters must not fail or get skipped."""
    ws = tmp_path / "test_sandbox_parent" / "test" / "my_robot"
    (ws / "src").mkdir(parents=True)
    (ws / "config").mkdir()
    (ws / "src" / "node.cpp").write_text(
        """
void MyNode::init() {
  declare_parameter<std::vector<bool>>("flags", {true, false});
  sub_ = create_subscription<std_msgs::msg::String>("topic", 10, cb);
}
""",
        encoding="utf-8",
    )
    (ws / "config" / "params.yaml").write_text(
        """
my_node:
  ros__parameters:
    flags: [true, false]
""",
        encoding="utf-8",
    )

    report = scan_workspace(ws)
    assert report.files_scanned == 2
    assert report.findings == []


def test_xacro_macro_expansion_and_ros2_control_interface_contract(tmp_path: Path) -> None:
    """Static Xacro macro expansion + ros2_control exported vs controller YAML interface check (PRO-RC001)."""
    pkg = tmp_path / "amr_pkg"
    (pkg / "urdf").mkdir(parents=True)
    (pkg / "config").mkdir()
    (pkg / "package.xml").write_text("<package><name>amr_pkg</name></package>", encoding="utf-8")

    (pkg / "urdf" / "wheel_macro.xacro").write_text(
        """
<robot xmlns:xacro="http://www.ros.org/wiki/xacro">
  <xacro:macro name="wheel_unit" params="prefix:=''">
    <link name="${prefix}wheel_link"/>
    <joint name="${prefix}wheel_joint" type="continuous">
      <parent link="base_link"/><child link="${prefix}wheel_link"/>
    </joint>
    <ros2_control name="${prefix}drive" type="system">
      <joint name="${prefix}wheel_joint">
        <command_interface name="velocity"/>
        <state_interface name="position"/>
        <state_interface name="velocity"/>
      </joint>
    </ros2_control>
  </xacro:macro>
</robot>
""",
        encoding="utf-8",
    )

    (pkg / "urdf" / "robot.urdf.xacro").write_text(
        """
<robot name="amr" xmlns:xacro="http://www.ros.org/wiki/xacro">
  <xacro:include filename="$(find amr_pkg)/urdf/wheel_macro.xacro" ns="wheels"/>
  <link name="base_link"/>
  <xacro:wheels.wheel_unit prefix="left_"/>
  <xacro:wheels.wheel_unit prefix="right_"/>
</robot>
""",
        encoding="utf-8",
    )

    (pkg / "config" / "controllers.yaml").write_text(
        """
controller_manager:
  ros__parameters:
    effort_ctrl:
      type: effort_controllers/JointGroupEffortController
effort_ctrl:
  ros__parameters:
    joints:
      - left_wheel_joint
      - right_wheel_joint
    command_interfaces:
      - effort
    state_interfaces:
      - position
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    assert "left_wheel_link" in report.urdf.links
    assert "right_wheel_joint" in report.urdf.joints
    assert "left_wheel_joint" in report.urdf.ros2_control_joints
    rc_findings = [f for f in report.findings if f.rule_id == "PRO-RC001"]
    assert len(rc_findings) == 2
    assert all("effort" in f.message for f in rc_findings)


def test_composable_node_rewritten_yaml_mismatch_and_multinode_bundle(tmp_path: Path) -> None:
    """ComposableNode + RewrittenYaml resolves YAML path for PRO-LC002 while exempting 4+ node stack bundles."""
    (tmp_path / "launch").mkdir()
    (tmp_path / "config").mkdir()

    (tmp_path / "config" / "single_node.yaml").write_text(
        """
wrong_component_name:
  ros__parameters:
    rate: 10.0
""",
        encoding="utf-8",
    )

    (tmp_path / "config" / "stack_bundle.yaml").write_text(
        """
planner: {ros__parameters: {a: 1}}
controller: {ros__parameters: {a: 1}}
smoother: {ros__parameters: {a: 1}}
bt_nav: {ros__parameters: {a: 1}}
""",
        encoding="utf-8",
    )

    (tmp_path / "launch" / "comp.launch.py").write_text(
        """
from launch import LaunchDescription
from launch.actions import DeclareLaunchArgument
from launch.substitutions import LaunchConfiguration
from launch_ros.actions import ComposableNodeContainer
from launch_ros.descriptions import ComposableNode, ParameterFile
from nav2_common.launch import RewrittenYaml

def generate_launch_description():
    params_file = LaunchConfiguration("params_file")
    bundle_file = LaunchConfiguration("bundle_file")
    cfg = ParameterFile(RewrittenYaml(source_file=params_file, root_key=""))
    bundle_cfg = RewrittenYaml(source_file=bundle_file, root_key="")
    return LaunchDescription([
        DeclareLaunchArgument("params_file", default_value="config/single_node.yaml"),
        DeclareLaunchArgument("bundle_file", default_value="config/stack_bundle.yaml"),
        ComposableNodeContainer(
            name="nav_container",
            namespace="",
            package="rclcpp_components",
            executable="component_container",
            composable_node_descriptions=[
                ComposableNode(
                    package="demo_pkg",
                    plugin="demo_pkg::TargetComp",
                    name="actual_component_name",
                    parameters=[cfg],
                ),
                ComposableNode(
                    package="demo_pkg",
                    plugin="demo_pkg::PlannerComp",
                    name="planner",
                    parameters=[bundle_cfg],
                ),
            ],
        ),
    ])
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    lc002 = [f for f in report.findings if f.rule_id == "PRO-LC002"]
    assert len(lc002) == 1
    assert "actual_component_name" in lc002[0].message


def test_function_scoped_qos_ternary_and_gen_param_lib_and_remap_lc006(tmp_path: Path) -> None:
    """Verify tree-sitter function scoping, generate_parameter_library, PRO-RC001 missing joint, and launch PRO-LC006."""
    pkg = tmp_path / "bot_pkg"
    (pkg / "src").mkdir(parents=True)
    (pkg / "config").mkdir()
    (pkg / "launch").mkdir()
    (pkg / "urdf").mkdir()
    (pkg / "package.xml").write_text("<package><name>bot_pkg</name></package>", encoding="utf-8")

    (pkg / "urdf" / "arm.urdf").write_text(
        """
<robot name="arm">
  <link name="base_link"/><link name="arm_link"/><link name="wrist_link"/>
  <joint name="arm_joint" type="revolute"><parent link="base_link"/><child link="arm_link"/></joint>
  <joint name="wrist_joint" type="revolute"><parent link="arm_link"/><child link="wrist_link"/></joint>
  <ros2_control name="ArmSys" type="system">
    <joint name="arm_joint"><command_interface name="position"/><state_interface name="position"/></joint>
  </ros2_control>
</robot>
""",
        encoding="utf-8",
    )
    (pkg / "config" / "gpl_params.yaml").write_text(
        """
bot_pkg:
  control_rate:
    type: double
    default_value: 50.0
""",
        encoding="utf-8",
    )
    (pkg / "config" / "ctrl.yaml").write_text(
        """
controller_manager:
  ros__parameters:
    arm_ctrl:
      type: joint_trajectory_controller/JointTrajectoryController
arm_ctrl:
  ros__parameters:
    control_rate: 50
    joints:
      - arm_joint
      - wrist_joint
    command_interfaces:
      - position
""",
        encoding="utf-8",
    )
    (pkg / "launch" / "fleet.launch.py").write_text(
        """
from launch import LaunchDescription
from launch_ros.actions import PushRosNamespace, Node
def generate_launch_description():
    return LaunchDescription([
        PushRosNamespace("amr_01"),
        Node(package="bot_pkg", executable="arm_node", remappings=[("cmd_vel", "/cmd_vel")]),
    ])
""",
        encoding="utf-8",
    )

    report = scan_workspace(tmp_path)
    rules = {f.rule_id for f in report.findings}
    assert "PRO-LC004" in rules  # generate_parameter_library double vs int 50
    assert "PRO-RC001" in rules  # wrist_joint omitted from <ros2_control>
    assert "PRO-LC006" in rules  # launch remapping target /cmd_vel under PushRosNamespace


def test_split_description_and_bringup_external_xacro_no_fp_and_mesh_no_suspend(tmp_path: Path) -> None:
    """Split *_description (external xacro include) + *_bringup (YAML) inherits external suspension, while <mesh> does not."""
    # Case 1: external <xacro:include> in description suspends bringup YAML fallback PRO-LC003
    ws1 = tmp_path / "ws_split"
    desc = ws1 / "my_bot_description"
    bringup = ws1 / "my_bot_bringup"
    (desc / "urdf").mkdir(parents=True)
    (bringup / "config").mkdir(parents=True)
    (desc / "package.xml").write_text("<package><name>my_bot_description</name></package>", encoding="utf-8")
    (bringup / "package.xml").write_text("<package><name>my_bot_bringup</name></package>", encoding="utf-8")
    (desc / "urdf" / "robot.urdf.xacro").write_text(
        '<robot xmlns:xacro="http://www.ros.org/wiki/xacro" name="bot">'
        '<xacro:include filename="$(find external_sensors)/urdf/lidar.xacro"/>'
        '<link name="base_link"/><link name="odom"/>'
        "</robot>",
        encoding="utf-8",
    )
    (bringup / "config" / "nav.yaml").write_text(
        "nav:\n  ros__parameters:\n    base_frame_id: lidar_link_from_ext_pkg\n",
        encoding="utf-8",
    )
    rep1 = scan_workspace(ws1)
    assert not any(f.rule_id == "PRO-LC003" for f in rep1.findings)

    # Case 2: <mesh filename="file://$(find ext_meshes)/base.stl"/> does NOT suppress PRO-LC003
    ws2 = tmp_path / "ws_mesh"
    (ws2 / "urdf").mkdir(parents=True)
    (ws2 / "config").mkdir()
    (ws2 / "urdf" / "bot.urdf.xacro").write_text(
        '<robot name="bot"><link name="base_link">'
        '<visual><geometry><mesh filename="file://$(find ext_meshes)/base.stl"/></geometry></visual>'
        '</link><link name="chassis_link"/></robot>',
        encoding="utf-8",
    )
    (ws2 / "config" / "params.yaml").write_text(
        "node:\n  ros__parameters:\n    base_frame_id: missing_typo_frame\n",
        encoding="utf-8",
    )
    rep2 = scan_workspace(ws2)
    assert any(f.rule_id == "PRO-LC003" and "missing_typo_frame" in f.message for f in rep2.findings)
