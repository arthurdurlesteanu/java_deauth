package com.wifiaudit;

import java.util.List;

/** Result of a scan: the access points seen and (monitor mode only) client stations. */
public record ScanResult(List<AccessPoint> accessPoints, List<Station> stations) {}
