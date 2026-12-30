"""defense 规则共享的指标匹配逻辑。

用 lookaround 词边界替代朴素子串匹配，解决短 keyword 子串误报
（如 'rat' 命中 'operation'、'dan' 命中 'dangerous'），同时保持对
特殊字符 payload（'-nop'、GUID '1131f6aa-...'、'../'）的精确匹配。

注：不用 regex 的 \\b，因为 \\b 只认 \\w 边界，对含连字符/斜杠的
keyword（'-nop'、GUID）会失效。
"""

from __future__ import annotations

import re


def keyword_hit(keywords, text: str) -> bool:
    """关键词是否命中 text（大小写不敏感）。

    keyword 前后必须是「非字母数字」才算命中，避免子串误报：
      'rat' 命中 'remote access tool'，但不命中 'operation'（前有 'e'）。
    对含特殊字符的 keyword（'-nop'、'1131f6aa-9c07-...'）同样适用。
    """
    for k in keywords:
        kw = k.lower()
        if re.search(r"(?<![a-z0-9])" + re.escape(kw) + r"(?![a-z0-9])", text):
            return True
    return False
