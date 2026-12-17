class RawResponse:
    def __init__(self, content_type, text):
        self.content_type = content_type
        self.body = text.encode("utf-8")
