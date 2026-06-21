# Selected destination analysis: 151.77.15.118

## High-level summary

- Packets: 166,444
- UDP packets: 166,014
- TCP packets: 430
- Capture duration: 3907.692634 s
- Mean rate: 0.367 Mb/s
- Flow count: 2
- UDP replayable: True

## Flow-size skew

- Gini over flow wire-bytes: 0.4998
- Top 1% flows carry 99.98% of bytes
- Top 10% flows carry 99.98% of bytes
- Flow wire-bytes p50/p90/p99: 89638072.0 / 161323142.4 / 177452283.2

## Burstiness

- Inter-arrival mean/p50/p90/p99 (us): 13829.516 / 106.812 / 5035.114 / 19065.747
- Inter-arrival CV: 1111.763
- 100 us bins: active=0.4080% cv_bytes=16.770 max/mean_bytes=638.436
- 1000 us bins: active=1.8113% cv_bytes=11.121 max/mean_bytes=298.380
- 10000 us bins: active=7.0520% cv_bytes=5.375 max/mean_bytes=95.676

## Top flows by wire bytes

| rank | src_ip | src_port | dst_port | proto | packets | wire_bytes |
| --- | --- | --- | --- | --- | ---: | ---: |
| 1 | 41.177.241.46 | 443 | 1687 | UDP | 166014 | 179244410 |
| 2 | 41.177.241.46 | 443 | 1678 | TCP | 430 | 31734 |
