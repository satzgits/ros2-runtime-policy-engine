import rclpy
from rosidl_runtime_py.utilities import get_message
from std_msgs.msg import String

rclpy.init()
n = rclpy.create_node("test_sub")
tnt = n.get_topic_names_and_types()
print("Topics:", tnt)

for name, types in tnt:
    if name in ["/rosout", "/parameter_events"]:
        continue
    print(f"\nTrying {name} ({types[0]})")
    try:
        msg_type = get_message(types[0])
        print(f"  Got type: {msg_type}")
        sub = n.create_subscription(msg_type, name, lambda m: None, 10)
        print(f"  Subscribed OK: {sub}")
    except Exception as e:
        print(f"  ERROR: {e}")

rclpy.shutdown()
