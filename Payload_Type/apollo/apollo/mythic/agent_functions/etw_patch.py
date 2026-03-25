from mythic_container.MythicCommandBase import *
import json


class EtwPatchArguments(TaskArguments):

    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="enable_patch",
                type=ParameterType.Boolean,
                default_value=True,
                description="True to patch ETW, False to restore original bytes.",
            ),
        ]

    async def parse_arguments(self):
        if len(self.command_line) == 0:
            self.add_arg("enable_patch", True, type=ParameterType.Boolean)
        elif self.command_line[0] == '{':
            self.load_args_from_json_string(self.command_line)
        else:
            val = self.command_line.strip().lower()
            self.add_arg("enable_patch", val not in ("false", "0", "unpatch", "restore"), type=ParameterType.Boolean)


class EtwPatchCommand(CommandBase):
    cmd = "etw_patch"
    needs_admin = False
    help_cmd = "etw_patch [true/false]"
    description = "Patch EtwEventWrite and NtTraceEvent in ntdll to return STATUS_SUCCESS, suppressing ETW events. Pass false to restore original bytes."
    version = 1
    author = ""
    argument_class = EtwPatchArguments
    attackmapping = ["T1562.001"]

    async def create_go_tasking(self, taskData: PTTaskMessageAllData) -> PTTaskCreateTaskingMessageResponse:
        response = PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID,
            Success=True,
        )
        enable = taskData.args.get_arg("enable_patch")
        response.DisplayParams = "patch" if enable else "unpatch"
        return response

    async def process_response(self, task: PTTaskMessageAllData, response: any) -> PTTaskProcessResponseMessageResponse:
        resp = PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)
        return resp
