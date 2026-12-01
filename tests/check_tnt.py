import rclpy
rclpy.init()
n = rclpy.create_node("test")
t = n.get_topic_names_and_types()
print(f"type={type(t)}")
if isinstance(t, dict):
    for k, v in t.items():
        print(f"  {k}: {v}")
elif isinstance(t, list):
    for k, v in t:
        print(f"  {k}: {v}")
rclpy.shutdown()
