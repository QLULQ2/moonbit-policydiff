# 优化前后交错运行对照

49 组配置，每版本各重复 5 次，共 490 个独立进程；固定种子打乱版本与案例次序。

仅双方都完成时计算耗时比；双方均未知的耗时只代表到预算耗尽的成本。运算计数包含索引构建扫描与节点检查，定义有所扩充，不能单凭减少的计数认定加速。

| 场景 | 规则数 | 修改数 | 运算上限 | 盒子上限 | 原结论 | 新结论 | 原中位 ms | 新中位 ms | 原/新耗时比 |
| --- | ---: | ---: | ---: | ---: | --- | --- | ---: | ---: | ---: |
| disjoint | 16 | 0 | 1000000 | 100000 | equivalent | equivalent | 0.469 | 0.440 | 1.06 |
| disjoint | 16 | 1 | 1000000 | 100000 | different | different | 0.495 | 0.418 | 1.18 |
| disjoint | 16 | 4 | 1000000 | 100000 | different | different | 0.507 | 0.390 | 1.30 |
| disjoint | 64 | 0 | 1000000 | 100000 | equivalent | equivalent | 6.055 | 2.816 | 2.15 |
| disjoint | 64 | 1 | 1000000 | 100000 | different | different | 5.534 | 2.754 | 2.01 |
| disjoint | 64 | 16 | 1000000 | 100000 | different | different | 5.345 | 2.415 | 2.21 |
| disjoint | 256 | 0 | 1000000 | 100000 | equivalent | equivalent | 87.138 | 27.048 | 3.22 |
| disjoint | 256 | 1 | 1000000 | 100000 | different | different | 86.597 | 25.255 | 3.43 |
| disjoint | 256 | 64 | 1000000 | 100000 | different | different | 84.423 | 24.668 | 3.42 |
| disjoint | 1024 | 0 | 1000000 | 100000 | unknown | unknown | 122.969 | 73.583 | — |
| disjoint | 1024 | 1 | 1000000 | 100000 | unknown | unknown | 120.164 | 79.219 | — |
| disjoint | 1024 | 256 | 1000000 | 100000 | unknown | unknown | 124.123 | 74.623 | — |
| shadowed | 16 | 0 | 1000000 | 100000 | equivalent | equivalent | 0.079 | 0.095 | 0.84 |
| shadowed | 16 | 1 | 1000000 | 100000 | equivalent | equivalent | 0.073 | 0.089 | 0.82 |
| shadowed | 16 | 4 | 1000000 | 100000 | equivalent | equivalent | 0.072 | 0.085 | 0.85 |
| shadowed | 64 | 0 | 1000000 | 100000 | equivalent | equivalent | 0.215 | 0.208 | 1.03 |
| shadowed | 64 | 1 | 1000000 | 100000 | equivalent | equivalent | 0.217 | 0.240 | 0.91 |
| shadowed | 64 | 16 | 1000000 | 100000 | equivalent | equivalent | 0.217 | 0.203 | 1.07 |
| shadowed | 256 | 0 | 1000000 | 100000 | equivalent | equivalent | 0.804 | 0.759 | 1.06 |
| shadowed | 256 | 1 | 1000000 | 100000 | equivalent | equivalent | 0.773 | 0.714 | 1.08 |
| shadowed | 256 | 64 | 1000000 | 100000 | equivalent | equivalent | 0.757 | 0.702 | 1.08 |
| shadowed | 1024 | 0 | 1000000 | 100000 | equivalent | equivalent | 3.095 | 3.074 | 1.01 |
| shadowed | 1024 | 1 | 1000000 | 100000 | equivalent | equivalent | 3.313 | 2.759 | 1.20 |
| shadowed | 1024 | 256 | 1000000 | 100000 | equivalent | equivalent | 3.172 | 2.952 | 1.07 |
| stripes | 4 | 0 | 1000000 | 100000 | equivalent | equivalent | 0.561 | 0.507 | 1.11 |
| stripes | 4 | 1 | 1000000 | 100000 | different | different | 0.598 | 0.583 | 1.03 |
| stripes | 8 | 0 | 1000000 | 100000 | equivalent | equivalent | 7.845 | 4.511 | 1.74 |
| stripes | 8 | 1 | 1000000 | 100000 | different | different | 7.637 | 4.354 | 1.75 |
| stripes | 8 | 2 | 1000000 | 100000 | different | different | 7.771 | 4.217 | 1.84 |
| stripes | 16 | 0 | 1000000 | 100000 | unknown | equivalent | 184.981 | 49.782 | — |
| stripes | 16 | 1 | 1000000 | 100000 | unknown | different | 192.785 | 50.861 | — |
| stripes | 16 | 4 | 1000000 | 100000 | unknown | different | 196.948 | 52.087 | — |
| stripes | 24 | 0 | 1000000 | 100000 | unknown | equivalent | 187.181 | 213.165 | — |
| stripes | 24 | 1 | 1000000 | 100000 | unknown | different | 183.616 | 226.029 | — |
| stripes | 24 | 6 | 1000000 | 100000 | unknown | different | 186.095 | 246.426 | — |
| stripes | 32 | 0 | 1000000 | 100000 | unknown | unknown | 168.523 | 263.281 | — |
| stripes | 32 | 1 | 1000000 | 100000 | unknown | unknown | 189.400 | 261.545 | — |
| stripes | 32 | 8 | 1000000 | 100000 | unknown | unknown | 175.684 | 275.842 | — |
| stripes | 64 | 0 | 1000000 | 100000 | unknown | unknown | 190.110 | 427.572 | — |
| stripes | 64 | 1 | 1000000 | 100000 | unknown | unknown | 170.812 | 416.344 | — |
| stripes | 64 | 16 | 1000000 | 100000 | unknown | unknown | 190.855 | 411.411 | — |
| disjoint | 256 | 1 | 100000 | 100000 | unknown | unknown | 12.566 | 7.917 | — |
| disjoint | 256 | 1 | 5000000 | 100000 | different | different | 78.031 | 30.038 | 2.60 |
| disjoint | 256 | 1 | 1000000 | 32 | unknown | unknown | 0.210 | 0.197 | — |
| disjoint | 256 | 1 | 1000000 | 256 | unknown | unknown | 2.629 | 1.036 | — |
| stripes | 16 | 1 | 100000 | 100000 | unknown | unknown | 19.165 | 26.766 | — |
| stripes | 16 | 1 | 5000000 | 100000 | different | different | 321.884 | 46.860 | 6.87 |
| stripes | 16 | 1 | 1000000 | 32 | unknown | unknown | 0.182 | 0.147 | — |
| stripes | 16 | 1 | 1000000 | 256 | unknown | unknown | 8.469 | 0.908 | — |

测量范围、内存采样局限与输入定义沿用 benchmarks/README.md。记录包含所有案例，不剔除退化或预算耗尽情况。
