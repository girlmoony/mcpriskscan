import shutil


def clean_workspace(path: str) -> None:
    shutil.rmtree(path)
