from contextvars import ContextVar


progress_callback = ContextVar("assessment_progress_callback", default=None)


def report_stage(stage):
    callback = progress_callback.get()
    if callback is not None:
        callback(stage)
