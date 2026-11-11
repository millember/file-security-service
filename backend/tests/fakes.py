from copy import deepcopy
from dataclasses import replace

from file_security.application.dto.credentials import ApiKeyRecord, ProjectRecord


class MemoryProjects:
    def __init__(self, state):
        self.state = state

    def get_by_code(self, code):
        return next((p for p in self.state.projects.values() if p.code == code), None)

    def add(self, *, project_id, code, name):
        row = ProjectRecord(project_id, code, name, True)
        self.state.projects[project_id] = row
        return row


class MemoryKeys:
    def __init__(self, state):
        self.state = state

    def get_by_id(self, key_id):
        key = self.state.keys.get(key_id)
        return replace(key, project=self.state.projects[key.project.id]) if key else None

    def get_by_prefix(self, prefix):
        return next(
            (self.get_by_id(k.id) for k in self.state.keys.values() if k.key_prefix == prefix), None
        )

    def list(self, *, project_id=None):
        return [
            self.get_by_id(k.id)
            for k in self.state.keys.values()
            if project_id is None or k.project.id == project_id
        ]

    def add(self, *, key_id, project_id, **values):
        row = ApiKeyRecord(
            id=key_id,
            project=self.state.projects[project_id],
            enabled=True,
            last_used_at=None,
            revoked_at=None,
            **values,
        )
        self.state.keys[key_id] = row
        return row

    def revoke(self, *, key_id, revoked_at):
        self.state.keys[key_id] = replace(
            self.state.keys[key_id], enabled=False, revoked_at=revoked_at
        )

    def touch_last_used(self, *, key_id, used_at):
        self.state.keys[key_id] = replace(self.state.keys[key_id], last_used_at=used_at)


class MemoryState:
    def __init__(self):
        self.projects = {}
        self.keys = {}
        self.commits = 0

    def uow(self):
        return MemoryUow(self)


class MemoryUow:
    def __init__(self, state):
        self.state = state
        self.projects = MemoryProjects(state)
        self.api_keys = MemoryKeys(state)

    def __enter__(self):
        self.snapshot = deepcopy((self.state.projects, self.state.keys))
        return self

    def __exit__(self, *args):
        self.rollback()

    def commit(self):
        self.state.commits += 1
        self.snapshot = deepcopy((self.state.projects, self.state.keys))

    def rollback(self):
        self.state.projects, self.state.keys = deepcopy(self.snapshot)
