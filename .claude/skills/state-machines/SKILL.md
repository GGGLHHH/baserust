---
name: state-machines
description: Use when an entity has a lifecycle status (draft/published/offline/deleted, pending/processing/ready/failed, order states…) — adding one, adding a state or transition, or changing how a status column is written. Decides enum + exhaustive transition fn (no state-machine crate), conditional UPDATE for atomicity, CHECK constraint, exits for every in-between state, and diagrams generated from code.
---

# 状态机(有生命周期的实体)

判断先于写法。**任何带「状态」的实体**(剧、分集、媒体资产、订单、工单……)都照这份做:状态是一个闭集枚举,流转只能经一个函数,写库是条件更新。

## 不用状态机库

`statig`、`rust-fsm` 这类库为**常驻内存、持续收事件**的对象设计(设备、长连接)。我们的实体每个请求从库里读出、改完写回,难点在持久化和并发,这些库都管不到,只多一层宏。用 Rust 自己的 `enum` + 穷尽 `match`:编译器保证每种状态都处理到。

## 写法

**1. 状态 = 闭集枚举**,放核心 crate 的 `model.rs`,照 `closed-enums` skill(`ALL` / `as_str` / `FromStr`、wire 名 = 库里存的字符串、对外 schema 用标记类型)。

**2. 动作也是枚举,流转是一个纯函数**:

```rust
pub enum DramaAction { Publish, Unpublish, Delete, Restore }

impl DramaStatus {
    /// 唯一的流转规则。不在这里的组合一律不允许。
    pub fn apply(self, action: DramaAction) -> Result<Self, InvalidTransition> {
        use {DramaAction as A, DramaStatus as S};
        match (self, action) {
            (S::Draft | S::Offline, A::Publish) => Ok(S::Published),
            (S::Published, A::Unpublish) => Ok(S::Offline),
            (S::Draft | S::Offline, A::Delete) => Ok(S::Deleted),
            (S::Deleted, A::Restore) => Ok(S::Offline),
            (from, action) => Err(InvalidTransition { from, action }),
        }
    }
}
```

- 末尾那条兜底只收「不允许的组合」,**允许的组合一条条写出来**,不要用 `_` 吞掉某个状态的全部动作。
- 前置条件(上架检查、权限)不写进 `apply`:`apply` 只管「这个状态能不能做这个动作」,别的检查在 service 里、在 `apply` 之前。
- **同一个动作重做**(已上架再点上架)按幂等处理:service 看到目标状态已经是结果,直接返回成功、不写库、不发事件。重试和重复回调因此是安全的。

**3. 写库 = 条件更新**,不要「先读、判断、再写」两步:

```sql
UPDATE app.dramas SET status = $3, updated_at = now()
 WHERE tenant_id = $1 AND id = $2 AND status = ANY($4)   -- $4 = 允许做这个动作的起始状态
```

影响 0 行时再读一次分清:不存在 → `AppError::NotFound`;状态不对(被别人抢先改了) → `AppError::Conflict`(409,消息写当前状态)。多步写(改状态 + 写流水 / 清缓存记录)按 `transactions` skill 做成一个仓储方法。内存实现在同一把锁里先校验后改。

**4. 数据库兜底**:状态列 `text NOT NULL` + `CHECK (status IN (...))`,值和 `ALL` 一致;加状态的迁移同时改 CHECK。

**5. 只在真的变了时发领域事件**(幂等的重做不发)。

## 拆开,别做成一个大状态机

互相独立的维度各自一个状态机:剧的「发布状态」和视频的「转码状态」就是两个。**「前台能不能看到 / 能不能播」是由几个状态算出来的**,写成核心里的一个纯函数,配一张真值表测试,不另存一个字段。

**不用几个布尔 / 可空字段凑状态**(`is_published` + `deleted_at` + `has_video`):三个字段 8 种组合,总有几种本不该存在却拦不住。时间戳(`published_at`)可以留着当数据,但「现在是什么状态」只看状态列。

## 中间态必须有出口

「处理中」「上传中」「支付中」这类状态,写清楚每一种出法:

| 出口 | 做法 |
|---|---|
| 成功 / 失败 | 正常流转 |
| 超时 / 处理进程崩溃 | 进入时记 `*_started_at`(或租约 `lease_until`)和尝试次数;后台任务把超时的挪回可重试或挪到失败 |
| 人工 | 后台有「重试」「标记失败」入口,同样走 `apply` |

没有超时回收的中间态 = 早晚有记录永远卡在里面。

## 状态图从代码生成

测试把 `ALL` 状态 × 全部动作逐个喂给 `apply`,把成功的组合导出成 Mermaid,和 `docs/state-machines/<实体>.md` 比对;对不上就失败,`UPDATE_STATE_DIAGRAMS=1` 重写。图由 `apply` 推出来,不会和代码对不上。这个辅助函数还没有:**第一个用到的模块把它写进 `kernel`,并回来更新这一节**。

## 测试

- `apply`:每个允许的组合一条,不允许的抽查并断言错误。
- 条件更新:PG conformance 里并发两次同一动作,只有一次成功,另一次 409 或幂等成功,行数据只变一次。
- 可见性函数:真值表。
- 前端用生成的联合类型(`closed-enums` 的「前端 import,不手写」),`Record<状态, 文案>` 缺项编译失败。

## Red flags

- `if status == "published" { ... } else if ...` 散落在 service / handler 里 → 收进 `apply`
- `UPDATE ... SET status = $x WHERE id = $y` 没带起始状态 → 并发会覆盖别人的修改
- 新加一个 `is_xxx` 布尔表达生命周期 → 改成状态枚举里的一个值,或者拆出一个独立的状态机
- 一个「处理中」状态没有超时和重试 → 加出口再上线
