# DatumLatch

**Open-source (`Apache-2.0`) deterministic ROS 2 system-contract verifier and SPDX 2.3 workspace traceability CLI ([datumlatch.dev](https://datumlatch.dev)).**

DatumLatch performs offline, zero-network static verification across ROS 2 `URDF/Xacro`, `Launch` (`.launch.py`, `.launch.xml`, `.launch.yaml`), parameter `YAML` (including PickNik `generate_parameter_library`), `FastDDS/CycloneDDS XML`, `<ros2_control>`, and `rclcpp`/`rclpy` source files (powered by `tree-sitter-cpp`), emitting SARIF 2.1.0 with inline `datumlatch-ignore` suppressions, deterministic SHA-256 verification bundles, and SPDX 2.3 workspace SBOMs.

> **Companion Tool:** Single-file physical units, coordinate frames, quaternion conventions, and Z3 SMT division-by-zero checks live in our companion open-source repo [ros2-phys-guard](https://github.com/Aiman003516/ros2-phys-guard) (`pip install git+https://github.com/Aiman003516/ros2-phys-guard.git`, CLI `physguard`). Separating the two keeps `datumlatch` free of `z3-solver` and network client dependencies for minimal air-gapped CI containers.

## Supported Scope (`11` Deterministic Contract Rules)
- **ROS 2 Distros:** Humble, Jazzy, Lyrical, Rolling (`rclcpp` / `rclpy` / `ros2_control` / `ComposableNode` / `RewrittenYaml`)
- **DDS QoS & Discovery (`4` rules):** `PRO-QOS001`, `PRO-QOS002`, `PRO-QOS003`, `PRO-QOS005`
- **Launch / YAML / URDF / ros2_control (`6` rules):** `PRO-LC001`, `PRO-LC002`, `PRO-LC003`, `PRO-LC004`, `PRO-LC006`, `PRO-RC001`
- **Distro Migration (`1` rule):** `PRO-MIG001` (Humble → Jazzy/Lyrical `Twist` vs. `TwistStamped`, including Jazzy/Lyrical `diff_drive_controller` default `TwistStamped` vs. Nav2 `enable_stamped_cmd_vel`)

## Quick Start (`pip` & Read-Only Air-Gapped Docker)

```bash
# 1) Install directly from GitHub with zero login or license gates (Apache-2.0)
pip install "git+https://github.com/Aiman003516/datumlatch.git@v0.4.0"
datumlatch scan /path/to/ros2_ws --sarif-out out/datumlatch.sarif --evidence-out out/evidence
datumlatch sbom /path/to/ros2_ws --out out/workspace.spdx.json

# 2) Or run offline in a hardened read-only container
docker run --rm --network none --read-only --tmpfs /tmp:rw,noexec,nosuid \
  --cap-drop=ALL --security-opt no-new-privileges:true \
  --user "$(id -u):$(id -g)" \
  -v "$(pwd):/workspace:ro" \
  -v "$(pwd)/out:/out:rw" \
  ghcr.io/aiman003516/datumlatch:0.4.0 scan /workspace \
  --commit-sha "$(git rev-parse HEAD)" \
  --sarif-out /out/datumlatch.sarif \
  --evidence-out /out/evidence
```

## Compliance & Non-Qualification Notice (Unqualified Engineering CI Aid)
DatumLatch emits deterministic static pre-release verification and configuration traceability records supporting **EU Machinery Regulation (Regulation (EU) 2023/1230, application Jan 20, 2027) Annex IV Part A** change control, **EN ISO 10218-1/2:2025**, **ISO 3691-4:2023**, and **EU Cyber Resilience Act (Regulation (EU) 2024/2847) Annex I Parts I & II** (configuration traceability and machine-readable workspace SBOM generation; does not execute Article 14 CSIRT breach reporting). DatumLatch is an **unqualified engineering CI aid (not qualified under IEC 61508-3 Tool Class T2/T3)** and does not certify functional safety (`PL`/`SIL`), replace hardware-in-the-loop validation, or substitute for Notified Body conformity assessment.
