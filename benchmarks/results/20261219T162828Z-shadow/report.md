# 规则遮挡解释规模实验

三次独立进程，native release；计时包括启动、输入读取与校验、解释计算和 JSON 输出，不与原先纯 analyze 计时直接比较。
运算预算 1,000,000，单集合盒子预算 100,000。规则数指目标之前的前置规则数量。

| 场景 | 前置规则 | 完成 | 进程中位 ms | 运算 | 最大盒子数 |
| --- | ---: | --- | ---: | ---: | ---: |
| source-gaps | 16 | True | 40.680 | 290 | 34 |
| source-gaps | 64 | True | 75.715 | 4226 | 130 |
| source-gaps | 256 | True | 96.887 | 66050 | 514 |
| source-gaps | 1024 | False | 265.942 | 1000000 | 1998 |
| first-covers | 16 | True | 39.326 | 5 | 2 |
| first-covers | 64 | True | 54.633 | 5 | 2 |
| first-covers | 256 | True | 67.573 | 5 | 2 |
| first-covers | 1024 | True | 87.174 | 5 | 2 |
| four-axis | 4 | True | 47.234 | 36 | 32 |
| four-axis | 8 | True | 44.916 | 250 | 162 |
| four-axis | 16 | True | 67.620 | 3138 | 1250 |
| four-axis | 24 | True | 156.414 | 16826 | 4802 |
| four-axis | 32 | True | 338.837 | 59074 | 13122 |
| four-axis | 64 | False | 514.836 | 543164 | 100000 |

source-gaps：间隔的 /32 来源；first-covers：第一条覆盖全部，后续无法命中；four-axis：四维交叉条带。
它们是合成输入，未测内存峰值，不作为生产性能保证。默认 compare 不调用解释算法，二者预算相互独立。
