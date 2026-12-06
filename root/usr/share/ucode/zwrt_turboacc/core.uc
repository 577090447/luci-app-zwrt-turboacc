'use strict';
// SPDX-License-Identifier: GPL-3.0-only
//
// Copyright (C) 2026 Arthur97172
// Copyright (C) 2026 AA9skillz-BN (ZWRT)
//
// ZWRT TurboACC runtime core — evolved from Arthur97172/luci-app-turboacc
// for ImmortalWrt upstream (firewall4 / nftables / Linux 6.12-6.18+).

import * as fs from 'fs';
import * as uci from 'uci';

export const VERSION = '1.0.0';
const CONFIG = 'turboacc';
const SECTION = 'config';
const FWCONFIG = 'firewall';
const FWDEFAULTS = '@defaults[0]';
const NETCONFIG = 'network';
const NETGLOBALS = '@globals[0]';

const HNAT = '/sys/kernel/debug/hnat';
const NSS_CONF = '/etc/nss.conf';
const WED_MODULES = [ 'mt7915e', 'mt7996e' ];

const HW_COMPAT = /(mediatek,mt(7621|7622|7623|7629|7981|7986|7988|2701)|qcom,ipq(40|60|80|95)|marvell,armada|airoha,(en|an)[0-9])/;
const MTK_COMPAT = /mediatek,mt(7621|7622|7623|7629|7981|7986|7988|2701)/;

export const PRESETS = {
	direct_hw: {
		id: 'direct_hw',
		name: '极速硬件直连',
		desc: '优先启用软/硬件流分载 + Full-Cone + BBR + 全核分流，适合无透明代理的高速宽带直连'
	},
	proxy_compat: {
		id: 'proxy_compat',
		name: '代理兼容均衡',
		desc: '推荐 · 软件分载（关硬件分载防旁路）+ Full-Cone + BBR + 全核分流，适配 OpenClash / sing-box / HomeProxy'
	},
	gaming_nat1: {
		id: 'gaming_nat1',
		name: '游戏低延迟 NAT1',
		desc: '软件分载 + Full-Cone NAT1 + BBR + 深度 RFS 流表，降低联机抖动与 NAT 限制'
	},
	clean_bbr: {
		id: 'clean_bbr',
		name: '纯净排障 / SQM 友好',
		desc: '关闭流分载与 Full-Cone，仅保留 BBR 与多核分流，避免绕过 SQM 限速或复杂 TPROXY 规则'
	}
};

function sys_root() {
	let r = getenv('ZWRT_TA_SYS_ROOT');
	if (!r || r == '/')
		return '';
	return replace(r, /\/+$/, '');
}

function sp(path) {
	return sys_root() + path;
}

function read_text(path) {
	let value = fs.readfile(sp(path));
	return value != null ? trim(replace(value, /\x00/g, '')) : null;
}

function read_raw(path) {
	return fs.readfile(sp(path));
}

function read_int(path) {
	let value = read_text(path);
	return value != null && match(value, /^-?[0-9]+$/) ? int(value) : null;
}

function write_text(path, value) {
	return fs.writefile(sp(path), value) != null;
}

function has_path(path) {
	return fs.access(sp(path)) != null;
}

function kernel_release() {
	return read_text('/proc/sys/kernel/osrelease') || '';
}

function mod_dir() {
	return '/lib/modules/' + kernel_release();
}

export function boolval(value) {
	if (value == null)
		return false;
	if (type(value) == 'bool')
		return value;
	if (type(value) == 'int')
		return value != 0;
	let v = lc(trim('' + value));
	return v == '1' || v == 'true' || v == 'yes' || v == 'on' || v == 'enabled' || v == 'y';
}

function module_dir(name) {
	let st = fs.stat(sp('/sys/module/' + name));
	return st != null && (st.type == 'directory' || st.type == 'dir' || st.type == 'link');
}

function module_file(name) {
	let base = mod_dir() + '/' + name;
	return has_path(base + '.ko') || has_path(base + '.ko.xz') || has_path(base + '.ko.gz');
}

function module_available(name) {
	if (module_dir(name) || module_file(name))
		return true;
	let builtin = read_raw(mod_dir() + '/modules.builtin');
	return builtin != null && index(builtin, name + '.ko') >= 0;
}

function module_refcnt(name) {
	return read_int('/sys/module/' + name + '/refcnt') ?? 0;
}

function nss_tier() {
	let src = read_raw(NSS_CONF);
	if (src == null)
		return null;
	for (let line in split('' + src, '\n')) {
		let m = match(line, /^\s*tier\s*=\s*['"]?([A-Za-z0-9_-]+)['"]?\s*$/);
		if (m != null)
			return m[1];
	}
	return 'wired';
}

function nss_ecm_ready() {
	let tier = nss_tier();
	return tier == null || tier == 'full';
}

export function fw4_caps() {
	let src = read_raw('/usr/share/ucode/fw4.uc');
	let caps = {
		fw4: src != null,
		flow_offloading: false,
		flow_offloading_hw: false,
		flow_offloading_hw_ipv6: false,
		fullcone: false,
		fullcone_boolean: false,
		fullcone6: false,
		tcpcca: false,
		hnat_mode: false
	};

	if (src == null)
		return caps;

	caps.flow_offloading = match(src, /flow_offloading\s*:\s*\[\s*"bool"/) != null;
	caps.flow_offloading_hw = match(src, /flow_offloading_hw\s*:\s*\[\s*"bool"/) != null;
	caps.flow_offloading_hw_ipv6 = match(src, /flow_offloading_hw_ipv6\s*:\s*\[\s*"bool"/) != null;
	caps.fullcone = match(src, /fullcone\s*:\s*\[\s*"(bool|int)"/) != null;
	caps.fullcone_boolean = match(src, /fullcone\s*:\s*\[\s*"bool"/) != null;
	caps.fullcone6 = match(src, /fullcone6\s*:\s*\[\s*"bool"/) != null;
	caps.tcpcca = match(src, /tcpcca\s*:\s*\[\s*"string"/) != null;
	caps.hnat_mode = match(src, /flow_offloading\s*==\s*"3"/) != null;

	return caps;
}

function boardinfo() {
	let src = read_raw('/etc/openwrt_release') ?? '';
	let target = match(src, /DISTRIB_TARGET='([^']*)'/);
	let arch = match(src, /DISTRIB_ARCH='([^']*)'/);
	let release = match(src, /DISTRIB_RELEASE='([^']*)'/);
	let model = read_text('/tmp/sysinfo/model') || read_text('/proc/device-tree/model') || null;
	let board = read_text('/tmp/sysinfo/board_name') || null;

	return {
		target: target ? target[1] : null,
		arch: arch ? arch[1] : null,
		release: release ? release[1] : null,
		model: model,
		board_name: board
	};
}

function compatible_entries() {
	let compat = read_raw('/proc/device-tree/compatible') ??
	             read_raw('/sys/firmware/devicetree/base/compatible');
	return compat != null ? split(compat, "\0") : [];
}

function compat_matches(entries, pattern) {
	for (let i = 0; i < length(entries); i++) {
		if (match(entries[i], pattern) != null)
			return true;
	}
	return false;
}

function hw_platform() {
	if (compat_matches(compatible_entries(), HW_COMPAT))
		return true;
	return module_dir('qca_ssdk') || module_dir('ess_edma') || module_dir('mtk_ppe');
}

function mtk_platform() {
	return compat_matches(compatible_entries(), MTK_COMPAT);
}

function hnat_available() {
	return module_available('mtkhnat') || has_path(HNAT);
}

function hnat_enabled() {
	let value = read_text(HNAT + '/hook_toggle');
	if (value == null)
		return false;
	value = lc(value);
	return value == '1' || value == 'enabled' || value == 'y' || value == 'yes';
}

function find_wed_info() {
	for (let mod in WED_MODULES) {
		let param_path = '/sys/module/' + mod + '/parameters/wed_enable';
		if (has_path(param_path)) {
			let mod_conf = '/etc/modules.d/' + mod;
			let cur = read_text(param_path);
			let boot_txt = read_text(mod_conf);
			let boot_val = null;
			if (boot_txt != null) {
				let bm = match(boot_txt, /wed_enable=([YyNn01])/);
				if (bm)
					boot_val = (bm[1] == 'Y' || bm[1] == 'y' || bm[1] == '1');
			}
			// Snapshot original boot-time state once in /tmp so we can detect reboot requirement honestly
			let snap_path = '/tmp/zwrt-turboacc-wed-boot-' + mod;
			let boot_actual = read_text(snap_path);
			if (boot_actual == null && cur != null) {
				write_text(snap_path, cur + '\n');
				boot_actual = cur;
			}
			return {
				module: mod,
				param_path: param_path,
				conf_path: has_path(mod_conf) ? mod_conf : null,
				kernel_value: cur,
				kernel_enabled: boolval(cur),
				boot_actual_enabled: boolval(boot_actual),
				boot_configured: boot_val
			};
		}
	}
	return null;
}

function persist_wed_module_conf(wed, enabled) {
	if (!wed || !wed.conf_path)
		return false;
	let raw = read_raw(wed.conf_path);
	if (raw == null)
		return false;
	let want = enabled ? 'Y' : 'N';
	let out = [];
	let matched = false;
	for (let line in split(trim(raw), '\n')) {
		if (match(line, regexp('^\\s*' + wed.module + '(\\s|$)'))) {
			matched = true;
			if (match(line, /wed_enable=[A-Za-z0-9]+/))
				push(out, replace(line, /wed_enable=[A-Za-z0-9]+/, 'wed_enable=' + want));
			else
				push(out, trim(line) + ' wed_enable=' + want);
		} else {
			push(out, line);
		}
	}
	if (!matched)
		push(out, wed.module + ' wed_enable=' + want);
	return write_text(wed.conf_path, join('\n', out) + '\n');
}

function nft_bin() {
	return has_path('/usr/sbin/nft') ? '/usr/sbin/nft' :
	       has_path('/sbin/nft') ? '/sbin/nft' : null;
}

function run_out(cmd, mock_file) {
	if (mock_file) {
		let mocked = read_raw(mock_file);
		if (mocked != null)
			return mocked;
	}
	if (length(sys_root()) > 0)
		return '';
	let fd = fs.popen(cmd, 'r');
	if (!fd)
		return '';
	let out = fd.read('all') ?? '';
	fd.close();
	return out;
}

function nft_probe(expression) {
	if (length(sys_root()) > 0)
		return false;
	let nft = nft_bin();
	if (nft == null)
		return false;
	let command = sprintf(
		"%s -c 'add table inet turboacc_probe; " +
		"add chain inet turboacc_probe c { type nat hook postrouting priority srcnat; policy accept; %s; }; ' " +
		">/dev/null 2>&1", nft, expression);
	return system(command) == 0;
}

export function read_cca_loaded() {
	let value = read_text('/proc/sys/net/ipv4/tcp_available_congestion_control');
	if (value == null)
		return [];
	return filter(split(value, ' '), function(item) { return item != ''; });
}

export function read_cca() {
	let list = read_cca_loaded();
	let seen = {};
	for (let a in list)
		seen[a] = true;

	// Also discover loadable tcp_*.ko* congestion control modules (e.g. tcp_bbr.ko)
	let files = fs.lsdir(sp(mod_dir())) || [];
	for (let f in files) {
		let m = match(f, /^tcp_([a-z0-9_]+)\.ko(\.(xz|gz))?$/);
		if (!m)
			continue;
		let algo = m[1];
		if (algo == 'diag' || algo == 'md5' || algo == 'sigpool')
			continue;
		if (!seen[algo]) {
			seen[algo] = true;
			push(list, algo);
		}
	}
	return list;
}

function cca_value(value, available) {
	if (value != null && index(available, value) >= 0)
		return value;
	if (index(available, 'cubic') >= 0)
		return 'cubic';
	return length(available) ? available[0] : 'cubic';
}

function fullcone_modes(caps) {
	let nft_mod = module_available('nft_fullcone');
	let nft = caps.fullcone && (nft_mod || nft_probe('fullcone'));
	let broadcom = caps.fullcone && !nft_mod && nft_probe('masquerade fullcone');
	return { nft: nft, broadcom: broadcom };
}

export function parse_flowtables(raw) {
	let res = {
		present: false,
		hw_offload_flag: false,
		devices: []
	};
	if (!raw || length(trim(raw)) == 0)
		return res;

	let in_fw4 = false;
	let in_ft = false;
	for (let line in split(raw, '\n')) {
		if (match(line, /^\s*table\s+inet\s+fw4\b/)) {
			in_fw4 = true;
			continue;
		}
		if (in_fw4 && match(line, /^\s*flowtable\s+\S+/)) {
			in_ft = true;
			res.present = true;
			continue;
		}
		if (in_ft) {
			if (match(line, /\bflags\s+offload\b/))
				res.hw_offload_flag = true;
			let dm = match(line, /devices\s*=\s*\{\s*([^}]+)\}/);
			if (dm) {
				for (let tok in split(dm[1], ',')) {
					let dev = trim(replace(tok, /"/g, ''));
					if (length(dev) > 0)
						push(res.devices, dev);
				}
			}
			if (match(line, /^\s*\}\s*$/))
				in_ft = false;
		}
	}
	return res;
}

export function inspect_nftables() {
	let nft = nft_bin();
	let ft_raw = run_out(nft ? (nft + ' list flowtables 2>/dev/null') : '', '/tmp/zwrt-ta-mock-flowtables');
	let tb_raw = run_out(nft ? (nft + ' list tables 2>/dev/null') : '', '/tmp/zwrt-ta-mock-tables');
	let nat_raw = run_out(
		nft ? (nft + ' list chain inet fw4 srcnat 2>/dev/null; ' + nft + ' list chain inet fw4 dstnat 2>/dev/null') : '',
		'/tmp/zwrt-ta-mock-nat'
	);

	let ft = parse_flowtables(ft_raw);
	let tables = [];
	for (let line in split(tb_raw || '', '\n')) {
		let m = match(line, /^\s*table\s+\S+\s+(\S+)/);
		if (m)
			push(tables, m[1]);
	}

	let fc_mode = null;
	let fc_ipv6 = false;
	if (nat_raw && index(nat_raw, 'fullcone') >= 0) {
		fc_mode = index(nat_raw, 'masquerade fullcone') >= 0 ? 'broadcom' : 'nft';
		if (match(nat_raw, /meta\s+nfproto\s+ipv6[^\n]*fullcone/))
			fc_ipv6 = true;
	}

	return {
		flowtable_present: ft.present,
		hw_offload_flag: ft.hw_offload_flag,
		flowtable_devices: ft.devices,
		tables: tables,
		fullcone_live: fc_mode,
		fullcone6_live: fc_ipv6
	};
}

function read_conntrack() {
	let count = read_int('/proc/sys/net/netfilter/nf_conntrack_count');
	let max = read_int('/proc/sys/net/netfilter/nf_conntrack_max');
	let pct = (count != null && max != null && max > 0)
		? int(((count * 100.0) / (max * 1.0)) + 0.5)
		: null;
	return { count: count, max: max, pct: pct };
}

function read_packet_steering(c) {
	let ps = c.get(NETCONFIG, NETGLOBALS, 'packet_steering');
	let sf = c.get(NETCONFIG, NETGLOBALS, 'steering_flows');
	let mode = (ps == '0' || ps == '1' || ps == '2') ? ps : '0';
	let flows = (sf != null && match('' + sf, /^\d+$/)) ? int(sf) : 0;
	return {
		available: has_path('/etc/init.d/packet_steering'),
		supports_all_cpus: has_path('/usr/libexec/network/packet-steering.uc'),
		mode: mode,
		steering_flows: flows
	};
}

export function detect_environment(nft_info, c) {
	let proxies = [];
	let seen = {};
	function add_proxy(id, name, via) {
		if (seen[id])
			return;
		seen[id] = true;
		push(proxies, { id: id, name: name, via: via });
	}

	let table_map = [
		[ /^openclash/i, 'openclash', 'OpenClash' ],
		[ /^openbox/i, 'openbox', 'Open-Box' ],
		[ /^sing[-_]?box/i, 'sing-box', 'sing-box' ],
		[ /^homeproxy/i, 'homeproxy', 'HomeProxy' ],
		[ /^passwall2/i, 'passwall2', 'PassWall2' ],
		[ /^passwall/i, 'passwall', 'PassWall' ],
		[ /^nikki/i, 'nikki', 'Nikki (Mihomo)' ],
		[ /^mihomo/i, 'mihomo', 'Mihomo' ],
		[ /^ssrp|shadowsocksr/i, 'ssrplus', 'SSR Plus+' ],
		[ /^dae/i, 'dae', 'DAE (eBPF)' ]
	];

	for (let tb in (nft_info.tables || [])) {
		for (let rule in table_map) {
			if (match(tb, rule[0]))
				add_proxy(rule[1], rule[2], 'nft table ' + tb);
		}
	}

	// Also detect active TUN proxy interfaces
	let net_devs = fs.lsdir(sp('/sys/class/net')) || [];
	for (let dev in net_devs) {
		if (match(dev, /^(openbox-tun|utun|Meta|singtun|tun-proxy|mihomo)/i))
			add_proxy('tun:' + dev, 'TUN 透明代理 (' + dev + ')', 'iface ' + dev);
	}

	// Detect active SQM QoS
	let sqm_active = false;
	if (has_path('/etc/config/sqm')) {
		try {
			c.foreach('sqm', 'queue', function(sec) {
				if (boolval(sec.enabled))
					sqm_active = true;
			});
		} catch (e) {}
	}

	return {
		proxies: proxies,
		proxy_active: length(proxies) > 0,
		sqm_active: sqm_active
	};
}

export function detect() {
	let caps = fw4_caps();
	let board = boardinfo();
	let fc = fullcone_modes(caps);
	let wed = find_wed_info();
	let c = uci.cursor();
	let ps = read_packet_steering(c);

	return {
		target: board.target,
		arch: board.arch,
		release: board.release,
		model: board.model,
		board_name: board.board_name,
		kernel: kernel_release(),
		fw4: caps.fw4,
		offloading: caps.flow_offloading,
		offloading_hw: caps.flow_offloading_hw && hw_platform(),
		offloading_hw_ipv6: caps.flow_offloading_hw_ipv6,
		hnat_mode: caps.hnat_mode,
		engines: {
			flow_offloading: caps.flow_offloading,
			fast_classifier: module_available('fast_classifier'),
			shortcut_fe_cm: module_available('shortcut_fe_cm'),
			mediatek_hnat: hnat_available(),
			qca_nss_ecm: has_path('/etc/init.d/qca-nss-ecm')
		},
		nss_tier: nss_tier(),
		nss_ecm_ready: nss_ecm_ready(),
		fullcone: caps.fullcone,
		fullcone_boolean: caps.fullcone_boolean,
		fullcone_nft: fc.nft,
		fullcone_broadcom: fc.broadcom,
		fullcone6: caps.fullcone6 && fc.nft,
		tcpcca: has_path('/proc/sys/net/ipv4/tcp_congestion_control'),
		cca: read_cca(),
		wed: wed != null && mtk_platform(),
		wed_module: wed ? wed.module : null,
		packet_steering: ps.available,
		packet_steering_all_cpus: ps.supports_all_cpus
	};
}

export function normalize_fastpath(value) {
	if (value == 'flow_offloading' || value == 'fast_classifier' ||
	    value == 'shortcut_fe_cm' || value == 'mediatek_hnat' ||
	    value == 'qca_nss_ecm')
		return value;
	return 'disabled';
}

export function read_settings(c_override) {
	let c = c_override || uci.cursor();
	let fo_hw = boolval(c.get(CONFIG, SECTION, 'fastpath_fo_hw'));
	let fo_hw_ipv6 = c.get(CONFIG, SECTION, 'fastpath_fo_hw_ipv6');
	let fullcone = c.get(CONFIG, SECTION, 'fullcone') ?? '0';
	let ps = read_packet_steering(c);

	return {
		fastpath: normalize_fastpath(c.get(CONFIG, SECTION, 'fastpath') ?? 'disabled'),
		fastpath_fo_hw: fo_hw,
		fastpath_fo_hw_ipv6: fo_hw_ipv6 == null ? true : boolval(fo_hw_ipv6),
		fastpath_fc_br: boolval(c.get(CONFIG, SECTION, 'fastpath_fc_br') ?? '1'),
		fastpath_fc_ipv6: boolval(c.get(CONFIG, SECTION, 'fastpath_fc_ipv6') ?? '1'),
		fastpath_mh_eth_hnat: boolval(c.get(CONFIG, SECTION, 'fastpath_mh_eth_hnat') ?? '1'),
		fastpath_mh_eth_hnat_v6: boolval(c.get(CONFIG, SECTION, 'fastpath_mh_eth_hnat_v6') ?? '1'),
		fastpath_mh_eth_hnat_wed: boolval(c.get(CONFIG, SECTION, 'fastpath_mh_eth_hnat_wed')),
		fullcone: (fullcone == '1' || fullcone == '2') ? fullcone : '0',
		fullcone6: boolval(c.get(CONFIG, SECTION, 'fullcone6')),
		tcpcca: c.get(CONFIG, SECTION, 'tcpcca') ?? 'cubic',
		packet_steering: ps.mode,
		steering_flows: ps.steering_flows,
		preset: c.get(CONFIG, SECTION, 'preset') ?? 'custom'
	};
}

function ensure_section(cursor) {
	if (cursor.get(CONFIG, SECTION) != null)
		return;
	cursor.load(CONFIG);
	let sid = cursor.add(CONFIG, 'turboacc');
	if (sid != null)
		cursor.rename(CONFIG, sid, SECTION);
}

function import_existing_defaults(cursor) {
	let has_marker = (cursor.get(CONFIG, SECTION, 'zwrt_import_firewall') != null)
		|| (cursor.get(CONFIG, SECTION, 'ap3000m_import_firewall') != null);
	if (!has_marker)
		return false;

	cursor.delete(CONFIG, SECTION, 'zwrt_import_firewall');
	cursor.delete(CONFIG, SECTION, 'ap3000m_import_firewall');

	if (boolval(cursor.get(CONFIG, SECTION, 'initialized')))
		return true;

	for (let key in [ 'sw_flow', 'hw_flow', 'sfe_flow', 'hw_wed', 'bbr_cca', 'fullcone_nat' ]) {
		if (cursor.get(CONFIG, SECTION, key) != null)
			return true;
	}

	let sw = cursor.get(FWCONFIG, FWDEFAULTS, 'flow_offloading');
	let hw = cursor.get(FWCONFIG, FWDEFAULTS, 'flow_offloading_hw');
	let fc = cursor.get(FWCONFIG, FWDEFAULTS, 'fullcone');
	let fc6 = cursor.get(FWCONFIG, FWDEFAULTS, 'fullcone6');

	if (sw == '0' || sw == '1')
		cursor.set(CONFIG, SECTION, 'fastpath', sw == '1' ? 'flow_offloading' : 'disabled');
	if (hw == '0' || hw == '1')
		cursor.set(CONFIG, SECTION, 'fastpath_fo_hw', hw);
	if (fc == '0' || fc == '1') {
		let features = detect();
		cursor.set(CONFIG, SECTION, 'fullcone', fc == '0' ? '0' :
			(features.fullcone_nft ? '1' : (features.fullcone_broadcom ? '2' : '0')));
	}
	if (fc6 == '0' || fc6 == '1')
		cursor.set(CONFIG, SECTION, 'fullcone6', fc6);

	let cca = cursor.get(FWCONFIG, FWDEFAULTS, 'tcpcca');
	if (cca != null && index(read_cca(), cca) >= 0)
		cursor.set(CONFIG, SECTION, 'tcpcca', cca);

	let wed = find_wed_info();
	if (wed != null && wed.kernel_value != null)
		cursor.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat_wed', wed.kernel_enabled ? '1' : '0');

	return true;
}

export function migrate_settings(cursor) {
	// Clean duplicate legacy ucitrack init triggers so saves do not apply twice
	let trigger_changed = false;
	cursor.foreach('ucitrack', 'turboacc', function(section) {
		if (section.init == 'turboacc' && section.exec == null) {
			cursor.delete('ucitrack', section['.name']);
			trigger_changed = true;
		}
	});
	if (trigger_changed)
		cursor.commit('ucitrack');

	ensure_section(cursor);
	let legacy = [ 'sw_flow', 'hw_flow', 'sfe_flow', 'hw_wed', 'bbr_cca', 'fullcone_nat' ];
	let old = {};
	for (let key in legacy)
		old[key] = cursor.get(CONFIG, SECTION, key);

	let changed = import_existing_defaults(cursor);
	if (cursor.get(CONFIG, SECTION, 'fastpath') == null) {
		let features = detect();
		let values = {
			fastpath: boolval(old.sw_flow) ? 'flow_offloading' : (boolval(old.sfe_flow) ? 'fast_classifier' : 'disabled'),
			fastpath_fo_hw: boolval(old.hw_flow) ? '1' : '0',
			fastpath_fo_hw_ipv6: '1',
			fastpath_fc_br: '1',
			fastpath_fc_ipv6: '1',
			fastpath_mh_eth_hnat: '1',
			fastpath_mh_eth_hnat_v6: '1',
			fastpath_mh_eth_hnat_wed: boolval(old.hw_wed) ? '1' : '0',
			fullcone: !boolval(old.fullcone_nat) ? '0' : (features.fullcone_nft ? '1' : (features.fullcone_broadcom ? '2' : '0')),
			fullcone6: '0',
			tcpcca: boolval(old.bbr_cca) ? 'bbr' : 'cubic'
		};
		for (let key in values) {
			if (cursor.get(CONFIG, SECTION, key) == null)
				cursor.set(CONFIG, SECTION, key, values[key]);
		}
		changed = true;
	}
	for (let key in legacy) {
		if (old[key] != null) {
			cursor.delete(CONFIG, SECTION, key);
			changed = true;
		}
	}
	if (cursor.get(CONFIG, SECTION, 'fastpath_fo_hw_applied') == null) {
		cursor.set(CONFIG, SECTION, 'fastpath_fo_hw_applied',
			boolval(cursor.get(CONFIG, SECTION, 'fastpath_fo_hw')) ? '1' : '0');
		changed = true;
	}
	if (!boolval(cursor.get(CONFIG, SECTION, 'initialized'))) {
		cursor.set(CONFIG, SECTION, 'initialized', '1');
		changed = true;
	}
	if (changed)
		cursor.commit(CONFIG);
}

function engine_usable(engine, caps, features) {
	if (engine == 'flow_offloading')
		return caps.flow_offloading;
	if (engine == 'qca_nss_ecm')
		return features.engines.qca_nss_ecm && features.nss_ecm_ready != false;
	return features.engines[engine] == true;
}

function stop_engine(engine) {
	if (engine != 'fast_classifier') {
		if (has_path('/sys/fast_classifier/skip_to_bridge_ingress'))
			write_text('/sys/fast_classifier/skip_to_bridge_ingress', '0');
		if (module_dir('fast_classifier')) {
			system('rm -f /dev/sfe_ipv6');
			system('rmmod fast_classifier 2>/dev/null');
		}
	}
	if (engine != 'shortcut_fe_cm' && module_dir('shortcut_fe_cm'))
		system('rmmod shortcut_fe_cm 2>/dev/null');
	if (engine != 'mediatek_hnat' && has_path(HNAT + '/hook_toggle'))
		write_text(HNAT + '/hook_toggle', '0');
}

function start_engine(engine, settings) {
	if (engine == 'fast_classifier') {
		if (!module_dir('fast_classifier'))
			system('modprobe fast_classifier 2>/dev/null');
		if (module_dir('fast_classifier')) {
			write_text('/sys/fast_classifier/skip_to_bridge_ingress', settings.fastpath_fc_br ? '1' : '0');
			if (settings.fastpath_fc_ipv6) {
				let dev = read_text('/sys/sfe_ipv6/debug_dev');
				if (dev != null && dev != '' && !has_path('/dev/sfe_ipv6'))
					system('mknod /dev/sfe_ipv6 c ' + dev + ' 0');
			} else {
				system('rm -f /dev/sfe_ipv6');
			}
			return true;
		}
		return false;
	}
	if (engine == 'shortcut_fe_cm') {
		if (!module_dir('shortcut_fe_cm'))
			system('modprobe shortcut_fe_cm 2>/dev/null');
		return module_dir('shortcut_fe_cm');
	}
	if (engine == 'mediatek_hnat') {
		if (!has_path(HNAT))
			return false;
		write_text(HNAT + '/hnat_setting', sprintf('8 %d', settings.fastpath_mh_eth_hnat_v6 ? 1 : 0));
		write_text(HNAT + '/hook_toggle', settings.fastpath_mh_eth_hnat ? '1' : '0');
		return true;
	}
	if (engine == 'qca_nss_ecm') {
		if (!nss_ecm_ready() || !has_path('/etc/init.d/qca-nss-ecm'))
			return false;
		system('/etc/init.d/qca-nss-ecm restart >/dev/null 2>&1');
		return true;
	}
	return true;
}

function desired_firewall(engine, settings, caps, features) {
	let desired = {};

	if (caps.flow_offloading) {
		if (engine == 'flow_offloading')
			desired.flow_offloading = '1';
		else if (engine == 'mediatek_hnat' && caps.hnat_mode && settings.fastpath_mh_eth_hnat)
			desired.flow_offloading = '3';
		else
			desired.flow_offloading = '0';
	}

	if (caps.flow_offloading_hw) {
		if (engine == 'flow_offloading' && features.offloading_hw)
			desired.flow_offloading_hw = settings.fastpath_fo_hw ? '1' : '0';
		else if (engine != 'flow_offloading')
			desired.flow_offloading_hw = '0';
	}

	if (caps.flow_offloading_hw_ipv6)
		desired.flow_offloading_hw_ipv6 = settings.fastpath_fo_hw_ipv6 ? '1' : '0';

	if (caps.fullcone) {
		let mode = settings.fullcone;
		if (mode != '1' && mode != '2')
			mode = '0';
		if (mode == '1' && !features.fullcone_nft)
			mode = '0';
		if (mode == '2' && !features.fullcone_broadcom)
			mode = '0';
		desired.fullcone = (caps.fullcone_boolean && mode == '2') ? '1' : mode;
	}

	if (caps.fullcone6)
		desired.fullcone6 = (settings.fullcone6 && features.fullcone_nft) ? '1' : '0';

	if (caps.tcpcca)
		desired.tcpcca = cca_value(settings.tcpcca, features.cca);

	return desired;
}

function commit_firewall(desired, force_reload) {
	let c = uci.cursor();
	let changed = false;
	if (c.get(FWCONFIG, FWDEFAULTS) == null)
		return false;

	for (let key in desired) {
		let current = c.get(FWCONFIG, FWDEFAULTS, key);
		if (current == null || '' + current != desired[key]) {
			c.set(FWCONFIG, FWDEFAULTS, key, desired[key]);
			changed = true;
		}
	}

	if (changed)
		c.commit(FWCONFIG);

	if ((changed || force_reload) && has_path('/var/run/fw4.state'))
		system('/etc/init.d/firewall reload >/dev/null 2>&1');

	return changed;
}

function ensure_cca_loaded(wanted) {
	if (!wanted || !match(wanted, /^[a-z0-9_]+$/))
		return;
	if (index(read_cca_loaded(), wanted) < 0 && module_file('tcp_' + wanted))
		system('modprobe tcp_' + wanted + ' 2>/dev/null');
}

function apply_cca(value) {
	ensure_cca_loaded(value);
	let loaded = read_cca_loaded();
	if (!length(loaded))
		return;
	write_text('/proc/sys/net/ipv4/tcp_congestion_control', cca_value(value, loaded));
}

function set_opt(cursor, key, value) {
	if (cursor.get(CONFIG, SECTION, key) == value)
		return false;
	cursor.set(CONFIG, SECTION, key, value);
	return true;
}

export function apply(force_fw_reload) {
	let c = uci.cursor();
	migrate_settings(c);

	let wanted_cca = c.get(CONFIG, SECTION, 'tcpcca');
	if (wanted_cca)
		ensure_cca_loaded(wanted_cca);

	let settings = read_settings(c);
	let caps = fw4_caps();
	let features = detect();
	let engine = normalize_fastpath(settings.fastpath);
	let config_changed = false;

	if (!engine_usable(engine, caps, features))
		engine = 'disabled';

	stop_engine(engine);

	if (engine != 'disabled' && !start_engine(engine, settings))
		engine = 'disabled';

	if (c.get(CONFIG, SECTION) != null &&
	    engine == 'flow_offloading' && features.offloading_hw &&
	    !settings.fastpath_fo_hw &&
	    c.get(CONFIG, SECTION, 'fastpath_fo_hw_applied') == null &&
	    c.get(FWCONFIG, FWDEFAULTS, 'flow_offloading_hw') == '1') {
		settings.fastpath_fo_hw = true;
		config_changed = set_opt(c, 'fastpath_fo_hw', '1');
	}

	// MediaTek WED: persist in /etc/modules.d/<mod> AND write sysfs when active
	let wed = find_wed_info();
	let wed_reboot_required = false;
	if (wed != null && mtk_platform()) {
		let wed_want = (engine == 'flow_offloading' && settings.fastpath_fo_hw && features.offloading_hw && settings.fastpath_mh_eth_hnat_wed);
		persist_wed_module_conf(wed, wed_want);
		write_text(wed.param_path, wed_want ? 'Y' : 'N');
		wed_reboot_required = (wed_want != wed.boot_actual_enabled);
	}

	let desired = desired_firewall(engine, settings, caps, features);

	if (c.get(CONFIG, SECTION) != null &&
	    desired.flow_offloading_hw != null &&
	    set_opt(c, 'fastpath_fo_hw_applied', desired.flow_offloading_hw))
		config_changed = true;

	if (config_changed)
		c.commit(CONFIG);

	commit_firewall(desired, !!force_fw_reload);
	apply_cca(desired.tcpcca ?? settings.tcpcca);

	return {
		ok: true,
		wed_reboot_required: wed_reboot_required
	};
}

export function stop() {
	let caps = fw4_caps();
	let desired = {};

	stop_engine('disabled');

	if (caps.flow_offloading)
		desired.flow_offloading = '0';
	if (caps.flow_offloading_hw)
		desired.flow_offloading_hw = '0';
	if (caps.flow_offloading_hw_ipv6)
		desired.flow_offloading_hw_ipv6 = '1';
	if (caps.fullcone)
		desired.fullcone = '0';
	if (caps.fullcone6)
		desired.fullcone6 = '0';

	commit_firewall(desired, false);
	return 0;
}

export function defaults(force_reset) {
	let c = uci.cursor();
	if (!force_reset) {
		migrate_settings(c);
		if (boolval(c.get(CONFIG, SECTION, 'initialized')))
			return 0;
	} else {
		ensure_section(c);
	}

	let caps = fw4_caps();
	let features = detect();
	let engine = 'disabled';

	if (features.engines.qca_nss_ecm && features.nss_ecm_ready)
		engine = 'qca_nss_ecm';
	else if (features.engines.mediatek_hnat)
		engine = 'mediatek_hnat';
	else if (caps.flow_offloading)
		engine = 'flow_offloading';
	else if (features.engines.fast_classifier)
		engine = 'fast_classifier';
	else if (features.engines.shortcut_fe_cm)
		engine = 'shortcut_fe_cm';

	let fo_hw = (engine == 'flow_offloading' && features.offloading_hw) ? '1' : '0';
	let current_cca = read_text('/proc/sys/net/ipv4/tcp_congestion_control');
	let prefer_cca = (index(features.cca, 'bbr') >= 0) ? 'bbr' : (current_cca ?? 'cubic');
	let cca = cca_value(prefer_cca, features.cca);

	c.set(CONFIG, SECTION, 'fastpath', engine);
	c.set(CONFIG, SECTION, 'fastpath_fo_hw', fo_hw);
	c.set(CONFIG, SECTION, 'fastpath_fo_hw_applied', fo_hw);
	c.set(CONFIG, SECTION, 'fastpath_fo_hw_ipv6', '1');
	c.set(CONFIG, SECTION, 'fastpath_fc_br', '1');
	c.set(CONFIG, SECTION, 'fastpath_fc_ipv6', '1');
	c.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat', '1');
	c.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat_v6', '1');
	c.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat_wed', '0');

	if (features.fullcone_nft)
		c.set(CONFIG, SECTION, 'fullcone', '1');
	else if (features.fullcone_broadcom)
		c.set(CONFIG, SECTION, 'fullcone', '2');
	else
		c.set(CONFIG, SECTION, 'fullcone', '0');

	c.set(CONFIG, SECTION, 'fullcone6', '0');
	c.set(CONFIG, SECTION, 'tcpcca', cca);
	c.set(CONFIG, SECTION, 'preset', 'custom');
	c.set(CONFIG, SECTION, 'initialized', '1');
	c.commit(CONFIG);

	return 0;
}

export function status(nft_override) {
	let c = uci.cursor();
	let nft_info = nft_override || inspect_nftables();
	let wed = find_wed_info();
	let ps = read_packet_steering(c);
	let ct = read_conntrack();

	let result = {
		engine: null,
		hw: false,
		hw_requested: false,
		hw_fallback: false,
		flowtable_devices: nft_info.flowtable_devices,
		fullcone: null,
		fullcone6: nft_info.fullcone6_live,
		cca: read_text('/proc/sys/net/ipv4/tcp_congestion_control'),
		running: has_path('/var/run/fw4.state'),
		nss_tier: nss_tier(),
		wed_kernel: wed ? wed.kernel_enabled : false,
		wed_boot: wed ? wed.boot_configured : null,
		wed_reboot_required: wed ? (wed.boot_configured != null && wed.boot_configured != wed.boot_actual_enabled) : false,
		packet_steering: ps.mode,
		steering_flows: ps.steering_flows,
		conntrack: ct
	};

	if (module_dir('ecm')) {
		result.engine = 'qca_nss_ecm';
	} else if (module_dir('fast_classifier')) {
		result.engine = 'fast_classifier';
	} else if (module_dir('shortcut_fe_cm')) {
		result.engine = 'shortcut_fe_cm';
	} else if (hnat_enabled()) {
		result.engine = 'mediatek_hnat';
	} else if (nft_info.flowtable_present || module_refcnt('nft_flow_offload') > 0) {
		result.engine = 'flow_offloading';
	}

	let wanted = normalize_fastpath(c.get(CONFIG, SECTION, 'fastpath') ?? 'disabled');
	if (result.engine == null && wanted == 'qca_nss_ecm' && !nss_ecm_ready())
		result.deferred = 'qca_nss_ecm';

	if (result.engine == 'flow_offloading') {
		let cfg_hw = boolval(c.get(CONFIG, SECTION, 'fastpath_fo_hw'));
		let fw_hw = c.get(FWCONFIG, FWDEFAULTS, 'flow_offloading_hw') == '1';
		result.hw_requested = cfg_hw && fw_hw;
		// Honest truth check: verify actual nftables `flags offload` when flowtable was inspected
		if (nft_info.flowtable_present) {
			result.hw = nft_info.hw_offload_flag;
			result.hw_fallback = result.hw_requested && !nft_info.hw_offload_flag;
		} else {
			result.hw = result.hw_requested;
		}
	}

	if (nft_info.fullcone_live != null) {
		result.fullcone = nft_info.fullcone_live;
	} else if (module_dir('nft_fullcone') && module_refcnt('nft_fullcone') > 0) {
		result.fullcone = 'nft';
	}

	return result;
}

export function build_conflicts(features, st, cfg, env) {
	let list = [];
	let proxy_names = [];
	for (let p in (env.proxies || []))
		push(proxy_names, p.name);
	let proxy_str = join(' / ', proxy_names);

	if (env.proxy_active && cfg.fastpath == 'flow_offloading' && cfg.fastpath_fo_hw) {
		push(list, {
			severity: 'warn',
			code: 'proxy_hw_offload',
			title: '检测到透明代理与硬件流分载同时开启',
			detail: '当前活跃代理：' + proxy_str + '。硬件流分载可能直接绕过 Netfilter/TPROXY/TUN 转发钩子导致代理分流失效或断流，建议一键切换「代理兼容均衡」预设。',
			recommended_preset: 'proxy_compat'
		});
	} else if (env.proxy_active && (cfg.fastpath == 'fast_classifier' || cfg.fastpath == 'shortcut_fe_cm' || cfg.fastpath == 'mediatek_hnat')) {
		push(list, {
			severity: 'warn',
			code: 'proxy_sfe_hnat',
			title: '检测到透明代理与旁路加速引擎冲突风险',
			detail: '当前活跃代理：' + proxy_str + '。SFE / HNAT 旁路转发易与透明代理冲突，建议改用 firewall4 软件分载或「代理兼容均衡」预设。',
			recommended_preset: 'proxy_compat'
		});
	}

	if (env.sqm_active && cfg.fastpath != 'disabled') {
		push(list, {
			severity: 'warn',
			code: 'sqm_offload',
			title: '检测到 SQM QoS 流量整形处于启用状态',
			detail: '流分载会绕过 Linux 队列整形（CAKE / fq_codel）导致 SQM 限速失效。若以低延迟抗缓冲膨胀优先，建议切换「纯净排障 / SQM 友好」预设。',
			recommended_preset: 'clean_bbr'
		});
	}

	if (st.hw_fallback) {
		push(list, {
			severity: 'info',
			code: 'hw_offload_fallback',
			title: '硬件流分载已由 firewall4 自动降级为软件分载',
			detail: '部分转发接口（如 USB 5G 网卡或虚拟网桥）不支持硬件流表，ImmortalWrt firewall4 已自动回退至软件流分载确保稳定转发，无需人工干预。',
			recommended_preset: null
		});
	}

	if (st.wed_reboot_required) {
		push(list, {
			severity: 'info',
			code: 'wed_reboot',
			title: 'MediaTek WED 启动参数已更新，重启后生效',
			detail: 'mt7915e / mt7996e 仅在驱动加载阶段读取 wed_enable 参数；配置已持久化写入 /etc/modules.d/，重启路由器后即可生效。',
			recommended_preset: null
		});
	}

	if (env.proxy_active && length(list) == 0) {
		push(list, {
			severity: 'ok',
			code: 'proxy_ok',
			title: '透明代理兼容状态良好',
			detail: '检测到活跃代理（' + proxy_str + '），当前加速策略与之兼容，未发现硬件旁路冲突。',
			recommended_preset: null
		});
	}

	return list;
}

export function build_summary() {
	let c = uci.cursor();
	let features = detect();
	let nft_info = inspect_nftables();
	let env = detect_environment(nft_info, c);
	let cfg = read_settings(c);
	let st = status(nft_info);
	let conflicts = build_conflicts(features, st, cfg, env);

	return {
		version: VERSION,
		ts: time(),
		features: features,
		status: st,
		config: cfg,
		presets: PRESETS,
		environment: env,
		conflicts: conflicts,
		diagnostics: {
			fw4_caps: fw4_caps(),
			nft_tables: nft_info.tables,
			flowtable_present: nft_info.flowtable_present,
			hw_offload_flag: nft_info.hw_offload_flag,
			flowtable_devices: nft_info.flowtable_devices
		}
	};
}

export function validate_and_apply_config(patch) {
	if (type(patch) != 'object')
		return { ok: false, error: '配置对象格式无效' };

	let c = uci.cursor();
	let features = detect();
	let cur = read_settings(c);

	let next_fp = ('fastpath' in patch) ? patch.fastpath : cur.fastpath;
	if (next_fp != 'disabled' && next_fp != 'flow_offloading' && next_fp != 'fast_classifier' &&
	    next_fp != 'shortcut_fe_cm' && next_fp != 'mediatek_hnat' && next_fp != 'qca_nss_ecm')
		return { ok: false, error: '不受支持的加速引擎：' + next_fp };

	let next_fc = ('fullcone' in patch) ? ('' + patch.fullcone) : cur.fullcone;
	if (next_fc != '0' && next_fc != '1' && next_fc != '2')
		return { ok: false, error: 'Full-Cone 模式仅支持 0 / 1 / 2' };

	let next_cca = ('tcpcca' in patch) ? trim('' + patch.tcpcca) : cur.tcpcca;
	if (!match(next_cca, /^[a-z0-9_]+$/) || index(features.cca, next_cca) < 0)
		return { ok: false, error: '不可用的 TCP 拥塞控制算法：' + next_cca };

	let next_ps = ('packet_steering' in patch) ? ('' + patch.packet_steering) : cur.packet_steering;
	if (next_ps != '0' && next_ps != '1' && next_ps != '2')
		return { ok: false, error: 'Packet Steering 模式仅支持 0 / 1 / 2' };

	let next_sf = ('steering_flows' in patch) ? int(patch.steering_flows) : cur.steering_flows;
	if (next_sf < 0 || next_sf > 4096)
		return { ok: false, error: 'RFS 流表深度须在 0..4096 之间' };

	let next_preset = ('preset' in patch) ? ('' + patch.preset) : 'custom';
	if (next_preset != 'direct_hw' && next_preset != 'proxy_compat' && next_preset != 'gaming_nat1' && next_preset != 'clean_bbr' && next_preset != 'custom')
		next_preset = 'custom';

	ensure_section(c);
	c.set(CONFIG, SECTION, 'fastpath', next_fp);
	c.set(CONFIG, SECTION, 'fastpath_fo_hw', boolval('fastpath_fo_hw' in patch ? patch.fastpath_fo_hw : cur.fastpath_fo_hw) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fastpath_fo_hw_ipv6', boolval('fastpath_fo_hw_ipv6' in patch ? patch.fastpath_fo_hw_ipv6 : cur.fastpath_fo_hw_ipv6) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fastpath_fc_br', boolval('fastpath_fc_br' in patch ? patch.fastpath_fc_br : cur.fastpath_fc_br) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fastpath_fc_ipv6', boolval('fastpath_fc_ipv6' in patch ? patch.fastpath_fc_ipv6 : cur.fastpath_fc_ipv6) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat', boolval('fastpath_mh_eth_hnat' in patch ? patch.fastpath_mh_eth_hnat : cur.fastpath_mh_eth_hnat) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat_v6', boolval('fastpath_mh_eth_hnat_v6' in patch ? patch.fastpath_mh_eth_hnat_v6 : cur.fastpath_mh_eth_hnat_v6) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat_wed', boolval('fastpath_mh_eth_hnat_wed' in patch ? patch.fastpath_mh_eth_hnat_wed : cur.fastpath_mh_eth_hnat_wed) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fullcone', next_fc);
	c.set(CONFIG, SECTION, 'fullcone6', boolval('fullcone6' in patch ? patch.fullcone6 : cur.fullcone6) ? '1' : '0');
	c.set(CONFIG, SECTION, 'tcpcca', next_cca);
	c.set(CONFIG, SECTION, 'preset', next_preset);
	c.set(CONFIG, SECTION, 'initialized', '1');
	c.commit(CONFIG);

	// Update ImmortalWrt native Packet Steering / RFS when supported and changed
	let ps_changed = false;
	if (features.packet_steering && (('packet_steering' in patch) || ('steering_flows' in patch))) {
		let eff_ps = (!features.packet_steering_all_cpus && next_ps == '2') ? '1' : next_ps;
		if (c.get(NETCONFIG, NETGLOBALS) != null) {
			if ((c.get(NETCONFIG, NETGLOBALS, 'packet_steering') ?? '0') != eff_ps) {
				c.set(NETCONFIG, NETGLOBALS, 'packet_steering', eff_ps);
				ps_changed = true;
			}
			let cur_sf = c.get(NETCONFIG, NETGLOBALS, 'steering_flows');
			if (next_sf > 0) {
				if (cur_sf != ('' + next_sf)) {
					c.set(NETCONFIG, NETGLOBALS, 'steering_flows', '' + next_sf);
					ps_changed = true;
				}
			} else if (cur_sf != null) {
				c.delete(NETCONFIG, NETGLOBALS, 'steering_flows');
				ps_changed = true;
			}
			if (ps_changed) {
				c.commit(NETCONFIG);
				system('/etc/init.d/packet_steering reload >/dev/null 2>&1');
			}
		}
	}

	let res = apply(false);
	return {
		ok: true,
		wed_reboot_required: res.wed_reboot_required,
		packet_steering_reloaded: ps_changed,
		summary: build_summary()
	};
}

export function apply_preset_by_id(id) {
	if (!PRESETS[id])
		return { ok: false, error: '未知预设：' + id };

	let f = detect();
	let best_cca = index(f.cca, 'bbr') >= 0 ? 'bbr' : cca_value('cubic', f.cca);
	let best_fc = f.fullcone_nft ? '1' : (f.fullcone_broadcom ? '2' : '0');
	let best_ps = f.packet_steering_all_cpus ? '2' : (f.packet_steering ? '1' : '0');
	let patch = {};

	if (id == 'direct_hw') {
		patch = {
			preset: 'direct_hw',
			fastpath: f.offloading ? 'flow_offloading' : 'disabled',
			fastpath_fo_hw: f.offloading_hw,
			fastpath_fo_hw_ipv6: true,
			fullcone: best_fc,
			fullcone6: false,
			tcpcca: best_cca,
			packet_steering: best_ps,
			steering_flows: f.packet_steering_all_cpus ? 128 : 0
		};
	} else if (id == 'proxy_compat') {
		patch = {
			preset: 'proxy_compat',
			fastpath: f.offloading ? 'flow_offloading' : 'disabled',
			fastpath_fo_hw: false,
			fastpath_mh_eth_hnat_wed: false,
			fullcone: best_fc,
			fullcone6: false,
			tcpcca: best_cca,
			packet_steering: best_ps,
			steering_flows: f.packet_steering_all_cpus ? 128 : 0
		};
	} else if (id == 'gaming_nat1') {
		patch = {
			preset: 'gaming_nat1',
			fastpath: f.offloading ? 'flow_offloading' : 'disabled',
			fastpath_fo_hw: false,
			fullcone: best_fc,
			fullcone6: false,
			tcpcca: best_cca,
			packet_steering: best_ps,
			steering_flows: f.packet_steering_all_cpus ? 256 : 0
		};
	} else if (id == 'clean_bbr') {
		patch = {
			preset: 'clean_bbr',
			fastpath: 'disabled',
			fastpath_fo_hw: false,
			fastpath_mh_eth_hnat_wed: false,
			fullcone: '0',
			fullcone6: false,
			tcpcca: best_cca,
			packet_steering: f.packet_steering ? '1' : '0',
			steering_flows: 0
		};
	}

	return validate_and_apply_config(patch);
}
