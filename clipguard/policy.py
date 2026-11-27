"""安全策略常量与级别判定。

本模块是全系统唯一的策略事实来源：格式名、安全级别、阻断字段集合、
确定性格式优先级、合成标记。任何其他模块都不得私自定义新的阻断规则。

设计约束（对应题面）：
* 纯数据、纯标准库；所有载荷都是固定合成分片，不接触真实剪贴板。
* “能返回低敏文本”只放行 TEXT 这一种格式；同一项携带的元数据、
  文件路径或其它格式必须各自独立过策略，绝不搭车放行。
"""

from __future__ import annotations

from enum import IntEnum
from typing import Final


class Level(IntEnum):
    """安全桌面级别。数值越大越敏感，数据只能从高向低单向流动。"""

    LOW = 1
    HIGH = 2


# ---- 固定格式名（虚构剪贴板格式，等价于 Windows CF_* 的角色） -----------

class Format:
    TEXT = "TEXT"            # 纯文本，低敏，唯一可跨高->低的内容格式
    RTF = "RTF"              # 富文本：携带字体/颜色等元数据
    ICON = "ICON"            # 图标位图：合成字节
    METADATA = "METADATA"    # 元数据字典：作者/来源/时间戳等
    FILEPATH = "FILEPATH"    # 文件路径：合成的虚构路径串
    DELAYED = "DELAYED"      # 延迟呈现副本：请求时才由属主渲染

    ALL: Final[tuple[str, ...]] = (
        TEXT, RTF, ICON, METADATA, FILEPATH, DELAYED,
    )


# ---- 阻断字段（blocked fields） -----------------------------------------
# 任一分片只要携带其中任一“高敏来源”字段，就禁止离开 HIGH 桌面。
# 这是字段级而非格式级规则：即使目标格式名仍被允许，转换链首次引入
# 这些字段也会阻断（见 conversions.py 的 provenance 跟踪）。
BLOCKED_FIELDS: Final[frozenset[str]] = frozenset({
    "internal_author",      # 内部作者标识
    "source_path",          # 来源文件路径
    "classification",       # 分级标签
    "machine_sid",          # 虚构机器安全标识
})

# 低敏侧允许出现的字段白名单（合成分片里的良性字段）。
LOW_ALLOWED_FIELDS: Final[frozenset[str]] = frozenset({
    "charset",
    "line_ending",
    "word_count",
})

# 跨级别（HIGH -> LOW）允许离开高敏桌面的内容格式白名单。
# 注意：这是“最终交付格式”白名单；RTF 等可以作为转换来源被清洗成
# TEXT，但 RTF 本身不得直接跨级别（它作为格式即携带呈现元数据）。
CROSS_LEVEL_ALLOWED_FORMATS: Final[frozenset[str]] = frozenset({Format.TEXT})

# 确定性格式选择优先级：接收端请求多个格式、或存在多个候选计划时，
# 永远按这个全序取第一个，保证多次协商结果逐字节一致。
FORMAT_PRECEDENCE: Final[tuple[str, ...]] = (
    Format.TEXT,
    Format.RTF,
    Format.ICON,
    Format.DELAYED,
    Format.METADATA,
    Format.FILEPATH,
)

# 每个延迟句柄的唯一标识前缀（合成，非系统句柄）。
HANDLE_PREFIX: Final[str] = "SYN-HANDLE-"

# 线协议魔数与版本，便于独立检查器识别。
WIRE_MAGIC: Final[bytes] = b"CLIPGUARD1\n"
