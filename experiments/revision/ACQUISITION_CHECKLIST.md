# Acquisition checklist

Captures A and B cannot be reproduced exactly: their capture-filter expression was not archived, their second IP fragments were not recorded, and the device mapping was inferred afterwards from the traffic. This checklist fixes what must be preserved in every new acquisition so that those gaps do not recur.

## 1. Capture command and environment

- [ ] Exact `tcpdump` command line, including interface, snap length and filter expression (or "no filter").
- [ ] Output of `ip -br addr`, `ip -br link` (MTU of every interface) and `ethtool -k <interface>` (offload settings).
- [ ] `tcpdump --version`, kernel version and the images of the core network functions (`docker ps`).
- [ ] The three counters printed by `tcpdump` on exit: packets captured, received by filter, dropped by kernel.
- [ ] Clock source and time zone of the capture host (`timedatectl`). Event times are logged in UTC on the same host.

## 2. Fragment completeness

- [ ] Capture on one named interface, without a port-based filter. A filter such as `udp port 2152` discards non-initial fragments, which carry no UDP header.
- [ ] Before the session, a 30-second test capture must contain non-initial fragments:
      `tcpdump -r test.pcap -n 'ip[6:2] & 0x1fff != 0' | head` prints at least one line while a device transfers large packets.
- [ ] If a second capture on the `any` pseudo-interface is kept for comparison, it is stored as a separate file.

## 3. Physical-device mapping

For every device: label used in the log, model, operating-system version, last digits of the IMSI, local address assigned by the network, and the background activity it performs during the session.

## 4. Execution log

One line per event, written at the moment of the action, with a UTC timestamp from the capture host:

- start and end of the baseline periods;
- start and end of the benign upload of each device;
- download and installation of the application;
- start of the execution, permissions granted, lock screen visible, upload finished, unlock, application closed and removed.

Only one device runs the experimental application at a time. The number and total size of the uploaded files are recorded, and the same files are used for the benign upload and for the execution.

## 5. Independent annotation evidence

- [ ] The server name and address of the experimental service, so that its connections can be annotated independently of the execution log.
- [ ] The benign control: which application or page uploaded the files, and to which server.
- [ ] SHA-256 of every capture file, computed right after the session.

## 6. Use of a validation acquisition

A validation acquisition is not used to choose features, window lengths or models. The fixed pipeline is applied to it once, and the result is reported as it is.
