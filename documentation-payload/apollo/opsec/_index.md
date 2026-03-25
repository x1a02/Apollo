+++
title = "OPSEC"
chapter = true
weight = 10
pre = "<b>1. </b>"
+++

## Table of Contents

Below are considerations about Apollo's underlying behavior that may affect decisions during operation. Use this as a guide to ensure proper OPSEC and avoid detection when using Apollo. Additionally, all artifacts that are generated during task execution are logged by Apollo into Mythic under the Artifacts tab. Review the documentation of each command to determine what artifacts are generated before executing a command.

- [API Resolvers](/agents/apollo/opsec/apiresolvers/) — DInvoke resolution chain and indirect syscall service
- [Evasion](/agents/apollo/opsec/evasion/) — SpawnTo, PPID, BlockDLLs, ETW Patch, NTDLL Unhook
- [Fork and Run Commands](/agents/apollo/opsec/forkandrun/)
- [Injection](/agents/apollo/opsec/injection/) — CreateRemoteThread, QueueUserAPC, NtCreateThreadEx (indirect syscall)
- [Environmental Keying](/agents/apollo/opsec/keying/)

## Example Artifacts

![artifacts](/agents/apollo/opsec/images/artifacts.png)
