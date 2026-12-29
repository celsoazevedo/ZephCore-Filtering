/*
 * SPDX-License-Identifier: MIT
 * FwdFilterOff - stands in for ZephCore's own request filter (helpers/FwdFilter.h) in builds with this one.
 *
 * Upstream's uses of its filter are compiled out beside this filter's hooks in app/RepeaterMesh.cpp, so its table
 * (<base>/filter) and its switches (the prefs fwd_filter and fwd_sweep) are never read or changed. Only the member that upstream's
 * unguarded lines name is left. The class must not itself be called FwdFilter: helpers/FwdFilter.cpp is still
 * compiled, and the linker could then pair its functions with this layout.
 */

#pragma once

class FwdFilterOff {
public:
	void clearCounters() {}
};

using FwdFilter = FwdFilterOff;
