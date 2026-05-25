# AI Agent Git 工作流备份草案

> 本文件仅作为讨论备份，不属于当前生效的 Agent 规则文档。
> 如需正式启用，应再迁移到项目根目录 `AGENTS.md` 或对应子模块 `AGENTS.md`。

## 目标

- AI Agent 的中间修改过程限制在本地临时分支中。
- 原分支历史保持干净，最终只展示 1 条用户确认的提交。
- Codex 或其他 AI Agent 修改失败时，可以稳定回滚到临时分支上的基线提交。
- 避免普通 merge 将 Agent 的多次中间 commit 暴露到原分支历史。

## 临时分支规则

- AI Agent 做文件修改时，应只在 `codex/task-YYYYMMDD-HHMMSS` 本地临时分支进行。
- 如果当前分支不是 `codex/task-YYYYMMDD-HHMMSS`，应基于当前分支新建 `codex/task-YYYYMMDD-HHMMSS` 本地分支后再修改。
- 分支名中的日期和时分秒使用创建分支时的本地时间，例如 `codex/task-20260522-150345`。
- 创建临时分支前必须检查工作区状态。
- 如果当前工作区存在未提交改动，AI Agent 应先说明这些改动文件，不得擅自丢弃或覆盖。

## 未提交改动处理

如果创建 `codex/task-YYYYMMDD-HHMMSS` 前原分支已有未提交改动，可以选择将这些改动带入临时分支，并在临时分支立即创建一次 baseline commit。

示例流程：

```bash
git checkout -b codex/task-20260522-150345
git add <用户确认纳入本次任务的文件>
git commit -m "chore: baseline before agent changes"
```

效果：

- 原分支不新增 commit。
- 原分支原有未提交改动被固定在临时分支的 baseline commit 中。
- 后续 Agent 修改出问题时，可以在临时分支回滚到 baseline commit。
- 最终 squash 回原分支时，baseline commit 和后续 Agent commit 会被压成 1 条最终 commit。

注意：

- baseline commit 只应提交用户确认纳入本次任务的文件。
- 不应无脑使用 `git add .`，避免混入无关文件、生成文件或本地私有文件。
- 如果未提交改动不属于本次任务，应先由用户自行提交、stash、忽略或移出工作区。

## 单次任务提交规则

- AI Agent 单次用户任务执行过程中不主动 commit。
- 每次用户要求 Agent 进行下一步修改前，Agent 应先在当前 `codex/task-YYYYMMDD-HHMMSS` 分支提交上一轮已完成改动。
- commit 只提交 Agent 本轮相关文件，不得混入用户无关改动。
- commit message 可以由 Agent 给出简短说明；如果用户指定 message，则使用用户指定内容。

## 功能完成后的合并规则

当用户明确说明功能开发完成后，才允许将 `codex/task-YYYYMMDD-HHMMSS` 合并回原分支。

合并必须使用 Squash：

```bash
git checkout <原分支>
git merge --squash codex/task-20260522-150345
git commit -m "<用户确认的最终提交信息>"
git branch -D codex/task-20260522-150345
```

约束：

- 禁止普通 `git merge codex/task-YYYYMMDD-HHMMSS`。
- 原分支最终只新增 1 条 commit。
- 最终 commit message 必须由用户提供或确认。
- Squash 合并完成并确认原分支状态正常后，删除对应 `codex/task-YYYYMMDD-HHMMSS` 本地临时分支。

## IDEA 中的 Squash 合并

在 IntelliJ IDEA / Android Studio 中可以按以下方式操作：

1. 切回原分支，例如 `main`。
2. 打开右下角分支菜单，选择对应的 `codex/task-YYYYMMDD-HHMMSS` 分支。
3. 选择 `Merge into Current...`。
4. 在弹窗中勾选 `Squash commit` 或 `Squash`。
5. 确认后，IDEA 会把临时分支改动放到原分支工作区或暂存区。
6. 在 Commit 窗口填写用户确认的最终 commit message。
7. 提交后删除对应的 `codex/task-YYYYMMDD-HHMMSS` 本地分支。

如果 IDEA 当前版本没有 Squash 选项，优先在 IDEA Terminal 中执行 `git merge --squash`。

## 本地私有文件处理

Git 没有“文件只被本地 Git 纳管，但永远不能推送到远程”的原生文件级机制。

只要某个文件进入本地 commit，而该 commit 被 push，这个文件就会被推送到远程。

可选方案：

- 永远不纳入主仓库：写入 `.gitignore`。
- 只在个人本地忽略：写入 `.git/info/exclude`。
- 已被 Git 跟踪但不应继续跟踪：使用 `git rm --cached <path>` 后再加入忽略规则。
- 需要本地版本管理但不进入主仓库：放入被主仓库忽略的目录，并在该目录内单独 `git init`。
- 需要防误推保护：添加本地 `pre-push` hook，检测敏感路径并拒绝 push。

不建议长期依赖：

```bash
git update-index --assume-unchanged <path>
git update-index --skip-worktree <path>
```

这两种方式更适合临时忽略已跟踪文件的本地变动，长期使用容易遗忘并增加排查成本。

```bash
git checkout main
git merge --squash codex/task-20260522-150345
git status
git commit -m "你想要的最终提交信息"
git branch -D codex/task-20260522-150345