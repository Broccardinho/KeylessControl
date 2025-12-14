import time
import base64
import json
import random
import RPi.GPIO as GPIO
from pubnub.pubnub import PubNub
from pubnub.pnconfiguration import PNConfiguration
from pubnub.callbacks import SubscribeCallback

# Clean up
GPIO.setwarnings(False)
GPIO.cleanup()

# GPIO Setup - USING WORKING PIN LAYOUT
PIR_PIN = 4         # GPIO4 (Pin 7)
GREEN_LED_PIN = 17  # GPIO17 (Pin 11)
RED_LED_PIN = 27    # GPIO27 (Pin 13)
BUZZER_PIN = 22     # GPIO22 (Pin 15)
SERVO_PIN = 18      # GPIO18 (Pin 12)

# Setup Pins
GPIO.setmode(GPIO.BCM)
GPIO.setup(PIR_PIN, GPIO.IN)
GPIO.setup(GREEN_LED_PIN, GPIO.OUT)
GPIO.setup(RED_LED_PIN, GPIO.OUT)
GPIO.setup(BUZZER_PIN, GPIO.OUT)
GPIO.setup(SERVO_PIN, GPIO.OUT)

# Initialize Servo
servo_pwm = GPIO.PWM(SERVO_PIN, 50)
servo_pwm.start(0)

# Global state
awaiting_response = False
door_locked = True
person_present = False

# PubNub Configuration - UPDATE WITH YOUR TEAM'S KEYS
pnconfig = PNConfiguration()
pnconfig.subscribe_key ="sub-c-aa5af376-63bb-448c-b9c8-1baadac12d17"
pnconfig.publish_key = "pub-c-248b0033-e2d8-40e5-b7d4-0123cb0d4ab6"
pnconfig.auth_key = "rpi-auth-key"
pnconfig.uuid = "keyless-door-pi-01"
pnconfig.ssl = True

pubnub = PubNub(pnconfig)

def unlock_door():
    global door_locked
    print("ACCESS GRANTED - Welcome authorized user!")

    print("Access denied!")
    time.sleep(3)
    GPIO.output(RED_LED_PIN, GPIO.LOW)

def lock_door():
    global door_locked
    if not door_locked:
        print("Locking door...")
        servo_pwm.ChangeDutyCycle(2.5)
        time.sleep(1)
        servo_pwm.ChangeDutyCycle(0)
        door_locked = True

class DoorSubscribeCallback(SubscribeCallback):
    def message(self, pubnub, message):
        print(f"Received message on channel: {message.channel}")
        print(f"Full message: {message.message}")

        try:
            response = message.message

            # Check if this is a command message from door_commands channel
            if "command" in response:
                command = response.get("command", "").lower()
                print(f"Processing command: {command}")

                if command == "unlock":
                    print("Server command: UNLOCK DOOR")
                    unlock_door()
                elif command == "deny":
                    print("Server command: DENY ACCESS")
                    deny_access()
                elif command == "lock":
                    print("Server command: LOCK DOOR")
                    lock_door()
                else:
                    print(f"Unknown command: {command}")
                    deny_access()  # Default to deny for unknown commands

            # Handle the old format (for backward compatibility)
            elif response.get("authorized") == True:
                print("Server response: ACCESS GRANTED (old format)")
                unlock_door()
            elif response.get("authorized") == False:
                print("Server response: ACCESS DENIED (old format)")
                deny_access()
            elif response.get("status") == "approved":
                print("Server response: ACCESS GRANTED (status format)")
                unlock_door()
            elif response.get("status") == "denied":
                print("Server response: ACCESS DENIED (status format)")
                deny_access()
            else:
                print("Unknown response format - defaulting to DENY")
                deny_access()

        except Exception as e:
            print(f"Error processing message: {e}")
            deny_access()

        print("Ready for next command")

# Main execution
print("Keyless Control System - COMMAND MODE")
print("====================================")
print("PIR Sensor: DISABLED")
print("PubNub: READY")
print("Mode: Waiting for remote commands")
print("Press Ctrl+C to exit")

# Initialize system
lock_door()
GPIO.output(GREEN_LED_PIN, GPIO.LOW)
GPIO.output(RED_LED_PIN, GPIO.LOW)

# Add PubNub listener
listener = DoorSubscribeCallback()
pubnub.add_listener(listener)
pubnub.subscribe().channels("door_commands").execute()

print("Subscribed to 'door_commands' channel")
print("")
print("SYSTEM READY - Waiting for commands...")
print("Supported commands: 'unlock', 'deny', 'lock'")
print("")

try:
    # Just keep the program running, waiting for PubNub messages
    while True:
        time.sleep(1)

except KeyboardInterrupt:
    print("Shutting down system...")
finally:
    servo_pwm.stop()
    GPIO.cleanup()
    print("System shut down cleanly")