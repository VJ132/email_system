class ApplicationServerResponses:
    AUTH_SUCCESS = b"\x01"
    INVALID_CREDS = b"\x02"

    REGISTRATION_SUCCESS = b"\x03"
    EMAIL_TAKEN = b"\x04"

    SESSION_VALIDATED = b"\x05"
    SESSION_EXPIRED = b"\x06"


    SEND_EMAIL_BODY = b"\x07"
    NON_EXISTENT_PEER = b"\x08"

    STREAMING_EMAIL_BODY = b"\x09"
    INVALID_SEQUENCE_NUMBER = b"\x0A"

    FROM_ID_VALIDATED = b"\x0B"
    INVALID_FROM_ID = b"\x0C"
