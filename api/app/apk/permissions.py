"""What a permission is worth as a guard on an exported component.

A component that names ``android:permission`` can only be reached by an app
that holds it. Whether that keeps anyone out depends on who can hold it — its
*protection level*:

  ``normal``     granted to any app that asks, at install, without a prompt;
  ``dangerous``  granted to any app whose user taps "allow";
  ``signature``  granted only to apps signed with the same key as the app that
                 declares it (for the platform's own: to the platform), with
                 the variants reserved to privileged apps or roles.

A component guarded by ``android.permission.INTERNET`` is therefore open to
every app on the device, and one guarded by ``BIND_JOB_SERVICE`` to the system
alone. The table below is the platform's own declaration of each permission
(frameworks/base core/res/AndroidManifest.xml), reduced to those two answers.
It is not complete: a platform permission it does not list is *not judged*,
which is neither answer.

Also here: the permissions an app requests that reach personal data or
powerful device features, by their full names.
"""

from __future__ import annotations

OPEN = "open"  # normal or dangerous: any app can come to hold it
RESTRICTED = "restricted"  # signature, privileged, a role: other apps cannot
UNKNOWN = "unknown"  # the platform's, and not in the table

_P = "android.permission."

# Granted to any app that declares it (normal), or that the user allows
# (dangerous). Either way an app that wants to reach the component can hold it.
_NORMAL = """
ACCESS_LOCATION_EXTRA_COMMANDS ACCESS_NETWORK_STATE ACCESS_NOTIFICATION_POLICY
ACCESS_WIFI_STATE BLUETOOTH BLUETOOTH_ADMIN BROADCAST_STICKY CALL_COMPANION_APP
CHANGE_NETWORK_STATE CHANGE_WIFI_MULTICAST_STATE CHANGE_WIFI_STATE
DETECT_SCREEN_CAPTURE DISABLE_KEYGUARD EXPAND_STATUS_BAR FLASHLIGHT
FOREGROUND_SERVICE FOREGROUND_SERVICE_CAMERA FOREGROUND_SERVICE_CONNECTED_DEVICE
FOREGROUND_SERVICE_DATA_SYNC FOREGROUND_SERVICE_HEALTH FOREGROUND_SERVICE_LOCATION
FOREGROUND_SERVICE_MEDIA_PLAYBACK FOREGROUND_SERVICE_MEDIA_PROCESSING
FOREGROUND_SERVICE_MEDIA_PROJECTION FOREGROUND_SERVICE_MICROPHONE
FOREGROUND_SERVICE_PHONE_CALL FOREGROUND_SERVICE_REMOTE_MESSAGING
FOREGROUND_SERVICE_SHORT_SERVICE FOREGROUND_SERVICE_SPECIAL_USE
FOREGROUND_SERVICE_SYSTEM_EXEMPTED GET_PACKAGE_SIZE GET_TASKS
HIDE_OVERLAY_WINDOWS HIGH_SAMPLING_RATE_SENSORS INTERNET KILL_BACKGROUND_PROCESSES
MANAGE_OWN_CALLS MODIFY_AUDIO_SETTINGS NFC NFC_PREFERRED_PAYMENT_INFO
NFC_TRANSACTION_EVENT PERSISTENT_ACTIVITY QUERY_ALL_PACKAGES READ_BASIC_PHONE_STATE
READ_SYNC_SETTINGS READ_SYNC_STATS RECEIVE_BOOT_COMPLETED REORDER_TASKS
REQUEST_COMPANION_PROFILE_WATCH REQUEST_COMPANION_RUN_IN_BACKGROUND
REQUEST_COMPANION_USE_DATA_IN_BACKGROUND REQUEST_DELETE_PACKAGES
REQUEST_IGNORE_BATTERY_OPTIMIZATIONS REQUEST_OBSERVE_COMPANION_DEVICE_PRESENCE
REQUEST_PASSWORD_COMPLEXITY RESTART_PACKAGES RUN_USER_INITIATED_JOBS
SET_WALLPAPER SET_WALLPAPER_HINTS TRANSMIT_IR UPDATE_PACKAGES_WITHOUT_USER_ACTION
USE_BIOMETRIC USE_EXACT_ALARM USE_FINGERPRINT USE_FULL_SCREEN_INTENT VIBRATE
WAKE_LOCK WRITE_SYNC_SETTINGS
"""
_DANGEROUS = """
ACCEPT_HANDOVER ACCESS_BACKGROUND_LOCATION ACCESS_COARSE_LOCATION
ACCESS_FINE_LOCATION ACCESS_MEDIA_LOCATION ACTIVITY_RECOGNITION ANSWER_PHONE_CALLS
BLUETOOTH_ADVERTISE BLUETOOTH_CONNECT BLUETOOTH_SCAN BODY_SENSORS
BODY_SENSORS_BACKGROUND CALL_PHONE CAMERA GET_ACCOUNTS NEARBY_WIFI_DEVICES
POST_NOTIFICATIONS PROCESS_OUTGOING_CALLS READ_CALENDAR READ_CALL_LOG
READ_CONTACTS READ_EXTERNAL_STORAGE READ_MEDIA_AUDIO READ_MEDIA_IMAGES
READ_MEDIA_VIDEO READ_MEDIA_VISUAL_USER_SELECTED READ_PHONE_NUMBERS
READ_PHONE_STATE READ_SMS RECEIVE_MMS RECEIVE_SMS RECEIVE_WAP_PUSH RECORD_AUDIO
SEND_SMS USE_SIP UWB_RANGING WRITE_CALENDAR WRITE_CALL_LOG WRITE_CONTACTS
WRITE_EXTERNAL_STORAGE
"""
# Signature level, with or without the flags that widen it to privileged apps,
# to a role, or to what the user switches on in Settings (appop): a permission
# check for another app's caller fails for all of them. Left out on purpose are
# the ones an app that targets an old API level is simply given
# (SYSTEM_ALERT_WINDOW, WRITE_SETTINGS): those are not judged.
_SIGNATURE = """
ACCESS_CHECKIN_PROPERTIES ACCOUNT_MANAGER BATTERY_STATS BROADCAST_PACKAGE_REMOVED
BROADCAST_SMS BROADCAST_WAP_PUSH CALL_PRIVILEGED CAPTURE_AUDIO_OUTPUT
CHANGE_COMPONENT_ENABLED_STATE CHANGE_CONFIGURATION CONTROL_LOCATION_UPDATES
DELETE_CACHE_FILES DELETE_PACKAGES DEVICE_POWER DIAGNOSTIC DUMP FACTORY_TEST
GLOBAL_SEARCH INSTALL_LOCATION_PROVIDER INSTALL_PACKAGES INTERACT_ACROSS_USERS
INTERACT_ACROSS_USERS_FULL LOCATION_HARDWARE MANAGE_DOCUMENTS
MANAGE_EXTERNAL_STORAGE MANAGE_MEDIA MANAGE_ONGOING_CALLS MANAGE_USERS
MASTER_CLEAR MEDIA_CONTENT_CONTROL MODIFY_PHONE_STATE MOUNT_FORMAT_FILESYSTEMS
MOUNT_UNMOUNT_FILESYSTEMS PACKAGE_USAGE_STATS READ_LOGS READ_PRECISE_PHONE_STATE
READ_PRIVILEGED_PHONE_STATE REBOOT REQUEST_INSTALL_PACKAGES
SEND_RESPOND_VIA_MESSAGE SET_ALWAYS_FINISH SET_ANIMATION_SCALE SET_DEBUG_APP
SET_PROCESS_LIMIT SET_TIME SET_TIME_ZONE SIGNAL_PERSISTENT_PROCESSES STATUS_BAR
UPDATE_DEVICE_STATS WRITE_APN_SETTINGS WRITE_GSERVICES
WRITE_SECURE_SETTINGS
"""

_LEVELS: dict[str, tuple[str, str]] = {
    **{_P + name: (OPEN, "normal") for name in _NORMAL.split()},
    **{_P + name: (OPEN, "dangerous") for name in _DANGEROUS.split()},
    **{_P + name: (RESTRICTED, "signature") for name in _SIGNATURE.split()},
    # Declared by the platform's own apps and by Google Play services: named by
    # nearly every app that receives a push message or reads an install
    # referrer, and held by the app that sends them alone.
    "com.google.android.c2dm.permission.SEND": (RESTRICTED, "signature"),
    "com.google.android.gms.permission.BIND_NETWORK_TASK_SERVICE": (RESTRICTED, "signature"),
    "com.google.android.gms.auth.api.phone.permission.SEND": (RESTRICTED, "signature"),
    "com.google.android.c2dm.permission.RECEIVE": (OPEN, "normal"),
    "com.android.launcher.permission.INSTALL_SHORTCUT": (OPEN, "normal"),
    "com.android.alarm.permission.SET_ALARM": (OPEN, "normal"),
    "com.android.voicemail.permission.ADD_VOICEMAIL": (OPEN, "dangerous"),
    "com.android.vending.BILLING": (OPEN, "normal"),
    "com.android.vending.CHECK_LICENSE": (OPEN, "normal"),
}

# Name spaces whose permissions are declared by the platform or by apps that
# ship with it. One that is not in the table is not judged — and is not taken
# for a permission nobody declares.
_PLATFORM_NAMESPACES = ("android.", "com.android.", "com.google.android.")


def is_platform(permission: str) -> bool:
    return permission.startswith(_PLATFORM_NAMESPACES)


def platform_level(permission: str) -> tuple[str, str]:
    """(OPEN, RESTRICTED or UNKNOWN; the protection level's name, "" when
    unknown) for a permission the platform or its own apps declare."""
    known = _LEVELS.get(permission)
    if known is not None:
        return known
    if permission.startswith(_P + "BIND_"):
        # What a service names so that only the system can bind to it. Every
        # one of them is signature level.
        return RESTRICTED, "signature"
    return UNKNOWN, ""


# Permissions an app *requests* that reach personal data or powerful device
# features, by full name: com.vendor.sdk.permission.CAMERA is a vendor's own
# permission, not the camera.
SENSITIVE = {
    _P + name: what
    for name, what in {
        "READ_SMS": "read text messages",
        "RECEIVE_SMS": "receive text messages",
        "RECEIVE_MMS": "receive multimedia messages",
        "SEND_SMS": "send text messages",
        "READ_CALL_LOG": "read the call log",
        "WRITE_CALL_LOG": "change the call log",
        "PROCESS_OUTGOING_CALLS": "see and redirect outgoing calls",
        "CALL_PHONE": "place calls",
        "ANSWER_PHONE_CALLS": "answer incoming calls",
        "READ_PHONE_STATE": "read the phone's identity and call state",
        "READ_PHONE_NUMBERS": "read the device's phone numbers",
        "READ_CONTACTS": "read contacts",
        "WRITE_CONTACTS": "change contacts",
        "GET_ACCOUNTS": "list the accounts on the device",
        "READ_CALENDAR": "read the calendar",
        "WRITE_CALENDAR": "change the calendar",
        "RECORD_AUDIO": "record audio",
        "CAMERA": "use the camera",
        "ACCESS_FINE_LOCATION": "read the precise location",
        "ACCESS_COARSE_LOCATION": "read the approximate location",
        "ACCESS_BACKGROUND_LOCATION": "read the location in the background",
        "ACTIVITY_RECOGNITION": "detect the user's physical activity",
        "BODY_SENSORS": "read body sensors",
        "BLUETOOTH_SCAN": "scan for nearby Bluetooth devices",
        "READ_EXTERNAL_STORAGE": "read shared storage",
        "WRITE_EXTERNAL_STORAGE": "write shared storage",
        "READ_MEDIA_IMAGES": "read the photos on the device",
        "READ_MEDIA_VIDEO": "read the videos on the device",
        "MANAGE_EXTERNAL_STORAGE": "manage all files on shared storage",
        "SYSTEM_ALERT_WINDOW": "draw over other apps",
        "REQUEST_INSTALL_PACKAGES": "install other apps",
        "QUERY_ALL_PACKAGES": "list every installed app",
        "PACKAGE_USAGE_STATS": "read which apps are used",
        "READ_LOGS": "read the system log",
        "WRITE_SETTINGS": "change system settings",
    }.items()
}

# Permissions a service or receiver *names* so that the system binds to it:
# what the component then is, once the user switches it on. An app does not
# request these; it declares a component guarded by one.
PRIVILEGED_BINDINGS = {
    _P + "BIND_ACCESSIBILITY_SERVICE": (
        "an accessibility service: it can read the screen of every app and act for the user"
    ),
    _P + "BIND_DEVICE_ADMIN": (
        "a device administrator: it can lock or wipe the device and set password rules"
    ),
    _P + "BIND_NOTIFICATION_LISTENER_SERVICE": (
        "a notification listener: it reads every notification, one-time codes included"
    ),
}
