from mythic_container.MythicCommandBase import *


class UnhookNtdllArguments(TaskArguments):

    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = []

    async def parse_arguments(self):
        pass


class UnhookNtdllCommand(CommandBase):
    cmd = "unhook_ntdll"
    needs_admin = False
    help_cmd = "unhook_ntdll"
    description = "Map a fresh copy of ntdll.dll from disk and overwrite the .text section in memory, removing all userland hooks. All NT API calls use indirect syscalls."
    version = 1
    author = ""
    argument_class = UnhookNtdllArguments
    attackmapping = ["T1562.001"]

    async def create_go_tasking(self, taskData: PTTaskMessageAllData) -> PTTaskCreateTaskingMessageResponse:
        response = PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID,
            Success=True,
        )
        return response

    async def process_response(self, task: PTTaskMessageAllData, response: any) -> PTTaskProcessResponseMessageResponse:
        resp = PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)
        return resp
