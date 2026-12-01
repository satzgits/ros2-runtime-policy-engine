#!/usr/bin/env python3
"""Persistent attacker - publishes on /videocorridor every 3 seconds."""
import rclpy
from std_msgs.msg import String
import time

rclpy.init()
node = rclpy.create_node("fake_attacker")
pub = node.create_publisher(String, "/videocorridor", 10)
time.sleep(1)

def timer_cb():
    global count
    count += 1
    msg = String()
    msg.data = f"unauthorized: frame data 196608 bytes at 03:00 hours [{count}]"
    pub.publish(msg)
    print(f"Published attack #{count} on /videocorridor")

count = 0
node.create_timer(3.0, timer_cb)
rclpy.spin(node)
rclpy.shutdown()
