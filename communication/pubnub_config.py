# import os
#
# from pubnub import pubnub
# from pubnub.pnconfiguration import PNConfiguration
# #from pubnub.pubnub import PubNub
# from pubnub.callbacks import SubscribeCallback
# from pubnub.enums import PNStatusCategory
# from datetime import datetime
#
# from pubnub.pnconfiguration import PNConfiguration
#
# pnconfig = PNConfiguration()
# pnconfig.publish_key = os.environ.get("PUBNUB_PUBLISH_KEY")
# pnconfig.subscribe_key = os.environ.get("PUBNUB_SUBSCRIBE_KEY")
# pnconfig.secret_key = os.environ.get("PUBNUB_SECRET_KEY")
#
# # PubNub UUID
# #pnconfig.uuid = "flask_server_1"
# pnconfig.ssl = True
# #pubnub = PubNub(pnconfig)
#
#
# #pi listener
# class MotionListener(SubscribeCallback):
#     def message(self, pubnub, message):
#         try:
#             data = message.message
#
#             if data.get("motion") == "detected":
#                 device = data.get("device")
#                 alert = data.get("alert")
#                 ts = data.get("timestamp")
#
#                 event_time = datetime.fromtimestamp(ts)
#
#                 db = get_db()
#                 with db.cursor() as cursor:
#                     cursor.execute("""
#                         INSERT INTO motion_logs
#                         (device, motion_status, alert_message, event_timestamp)
#                         VALUES (%s, %s, %s, %s)
#                     """, (
#                         device,
#                         "detected",
#                         alert,
#                         event_time
#                     ))
#                     db.commit()
#                 db.close()
#
#         except Exception as e:
#             print(f"Motion log error: {e}")
#
# pubnub.add_listener(MotionListener())
# pubnub.subscribe().channels("motion_alerts").execute()
#
#
