# 梯形图功率流监控渲染（powerflow.py）

对标 Micro/WIN SMART「程序状态监控」的功率流（power flow）视图：在给定变量
状态快照下，把梯形图中**导通（带电）的触点、线圈、盒与连线用高亮色描边**，
未导通部分保持普通细线。

本版本为**离线快照**：状态来自 JSON 文件 / 内置演示，输出静态 SVG。
数据结构已为"网关推送实时状态 → 重渲染"留好接口（见下文）。

## 用法

```bash
python3 powerflow.py ob1.bin --state state.json -o out.svg
python3 powerflow.py ob1.bin --demo -o out.svg            # 内置演示状态
python3 powerflow.py ob1.bin --demo --first-scan          # 模拟首扫描周期
python3 powerflow.py ob1.bin --state s.json --summary     # 附逐网络导通摘要
```

state.json（位地址 → 0/1；字符串 "true"/"on" 等也可；未知位默认 0）：

```json
{"I0.0": 1, "I0.1": 0, "Q0.1": 0, "VB100": 85}
```

兼容网关帧的嵌套形式 `{"i": {"I0.0": true}, "q": {...}}`（自动摊平）。
图注（SVG 标题下一行）会标注状态来源文件名或"内置演示"。

## 求值算法

输入 = ladparse 的网格模型（`cells[{row,col,type,w}]` +
`vlinks[{col,row0,row1}]`）。把每个**列边界**看作电气节点 `(row, boundary)`：

1. 左母线对所有"第 0 列有元素"的行供电 → `(row, 0)` 恒带电；
2. 按列边界从左到右推进一遍（布局由 ladparse 从指令流重建，保证能流
   单向无回路，故一遍收敛，无需迭代）：
   - 先处理该边界处的**竖线**（vlink = OR 汇合，纯导线：范围内任一节点
     带电则全部带电）；
   - 再求该列全部元素的输出：`pout = transfer(元素, pin)`，写入右边界节点
     `（row, col+w)`。
3. 元素传递函数：

   | 元素 | 类型码 | out / conduct | 说明 |
   |---|---|---|---|
   | NO 常开 | 0x14 | out=in ∧ (位==1) | conduct=位==1 |
   | NC 常闭 | 0x15 | out=in ∧ (位==0) | conduct=位==0 |
   | EU/ED 沿 | 0x19/0x1a | out=in | **直通假设**：静态快照求不出"沿"，标注于 assumptions |
   | NOT | 0x18 | out=¬in | RLO 取反（注意：输入不带电时输出反而带电） |
   | COIL/SET/RESET | 0x1b/0x1d/0x20 | out=in | 线圈带电=输入导通 |
   | BOX（TON/CALL/…） | 0x23 | out=in | EN→ENO 直通 |
   | HLINE / 未识别 | — | out=in | 未识别元素记入 assumptions |

4. SM 特殊点按真实语义覆盖状态字典：**SM0.0 恒 1**；**SM0.1 仅首扫描周期
   为 1**（`--first-scan` 时 1，否则 0）。字典里写 SM0.0=0 也会被覆盖。

高亮取 **RLO 流向观点**：非导通支路在 OR 汇合点之前的线段不亮（汇合竖线
本身亮）。例如 `LD I2.2 / ON I2.1 / S M0.2` 中 I2.1=1 时，下支路线段从
NC 右侧起变暗，竖线与线圈亮。元素本体：触点=输入带电且条件成立才亮；
线圈/盒=输入带电即亮。

## 接口（供实时刷新）

```python
import ladparse, powerflow

model   = ladparse.parse_block("ob1.bin")          # 块 → 网格模型（一次）
results = powerflow.evaluate_model(model, state)    # {(pou_i, net_i): 网络结果}
svg     = powerflow.render_powerflow(model, results, source_note="网关 5Hz 快照")

# 单网络：
res = powerflow.evaluate_network(net, state, first_scan=False)
# res = {'powered': bool,            # 任一输出带电
#        'nodes': {(row,边界): bool},# 全部节点带电状态
#        'cells': {(row,col): {...}},# 每元素 in/out/conduct/note
#        'outputs': {'Q0.0': True},  # 线圈/盒输出状态
#        'assumptions': [...]}       # 直通假设说明
```

接实时刷新的最小循环：读网关状态帧 → `flatten_state` → `evaluate_model` →
`render_powerflow` → 替换 SVG DOM。求值是是纯正向单遍，万级网络也是毫秒级。

## ladrender.py 的改动说明

为支持高亮，对 ladrender.py 做了**集中式可选参数**改动（默认行为不变，
`hl=None` 时输出与改动前逐字节一致，已用两份真机/自建样本 md5 校验）：

- `render(model, hl=None)`：hl 为 `{'color'?, 'legend'?, 'nets':
  {(pou_i, net_i): {'nodes': {...}, 'cells': {(row,col):(左通,右通,元素通)}}}}`；
- `render_network / draw_contact / draw_coil / draw_box` 增加可选高亮参数；
- 高亮模式下线段按"列边界分段"着色（普通模式仍是原来的整段一条线）；
- 图注 legend 独立一行（仅 hl 模式多出 18px 顶部空间）。

## 局限与未确认项

- **不模拟程序执行**：线圈/盒的输出不会回写为后续网络的触点状态
  （如 `= L60.0` 之后的 `LD L60.0` 用的是状态字典里的值，不是上一行算出的
  值）。真实监控里该值本就来自 PLC 实况，离线模式下由状态字典全权给定。
- **EU/ED 沿元素按直通处理**并在 assumptions 标注：静态快照没有上一周期
  状态，求不出沿（接实时状态后可缓存上一帧求沿，接口已留）。
- **盒一律 EN→ENO 直通**：指令执行错误导致 ENO 断开的情况离线无法判定；
  定时器/计数器的当前值（T37 等）若出现在触点操作数里，按状态字典中的
  位值处理（字典缺省 0）。
- 库 POU（fe 1e 44 加密记录）内部网络不可见，整页跳过（与 ladparse 一致）。
- 多支路网络逐行求值，`outputs` 汇总该网络全部输出；`powered` = 任一输出
  带电（部分支路带电部分不带电时摘要显示为带电，细节看 cells）。
