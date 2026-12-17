class ApiError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def body(self):
        return {"error": {"code": self.code, "message": self.message}}


def validation_error(message="validation failed"):
    return ApiError(422, "validation_failed", message)


def not_found(message="not found"):
    return ApiError(404, "not_found", message)


def unauthenticated(message="unauthenticated"):
    return ApiError(401, "unauthenticated", message)


def forbidden(message="forbidden"):
    return ApiError(403, "forbidden", message)
