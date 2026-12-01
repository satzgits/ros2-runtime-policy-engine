#!/usr/bin/env python3
"""Publish a simulated attack message on /videocorridor."""
import rclpy
from std_msgs.msg import String
import time

rclpy.init()
node = rclpy.create_node("fake_attacker")
pub = node.create_publisher(String, "/videocorridor", 10)
time.sleep(0.5)
msg = String()
msg.data = "unauthorized: frame data 196608 bytes at 03:00 hours"
pub.publish(msg)
print(f"Published attack on /videocorridor: {msg.data}")
rclpy.shutdown()
