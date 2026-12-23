#!./perl

use strict;
use warnings;

$| = 1;

BEGIN {
    my $srcdir = $ENV{'NETSNMP_SRC_DIR'} || "../..";
    my $config_h = "$srcdir/include/net-snmp/net-snmp-config.h";
    if (open(my $fh, '<', $config_h)) {
        while (<$fh>) {
            if (/#define\s+NETSNMP_DISABLE_SET_SUPPORT\b/ || /#define\s+NETSNMP_NO_WRITE_SUPPORT\b/) {
                print "1..0 # SKIP SET support is disabled\n";
                exit 0;
            }
        }
        close($fh);
    }
}

BEGIN {
    my $has_vacm = 0;
    my $has_sys  = 0;
    my ($fh1, $fh2);
    if (open($fh1, "<../../include/net-snmp/agent/agent_module_config.h") || open($fh1, "<../../include/net-snmp/agent/mib_module_config.h")) {
        while (<$fh1>) {
            $has_vacm = 1 if /#define USING_MIBII_VACM_CONF_MODULE\b/;
        }
        close($fh1);
    }
    if (open($fh2, "<../../include/net-snmp/agent/mib_module_config.h")) {
        while (<$fh2>) {
            $has_sys = 1 if /#define USING_MIBII_SYSTEM_MIB_MODULE\b/;
        }
        close($fh2);
    }
    if (!$has_vacm || !$has_sys) {
        print "1..0 # Skip async.t: required modules (vacm_conf/system_mib) not supported by agent\n";
        exit 0;
    }
}

BEGIN {
    eval "use Cwd qw(abs_path)";
}

use Test;
BEGIN {plan tests => 43}
use SNMP;

require "t/startagent.pl";
use vars qw($agent_host $agent_port $comm $bad_sec_name);


sub cb1; # forward reference
sub cb2;
sub cb3;
sub cb4;
sub cb5;
sub cb6;
sub cb7;
sub cbDummy;

$SNMP::verbose = 0;
$SNMP::dump_packet = 0;

my $sess = new SNMP::Session(DestHost => $agent_host, 
			  Version => 1, 
			  Community => $comm, 
			  RemotePort => $agent_port);

# try getting unregistered OID.
my $result = $sess->get([["HooHaaHooHaa","0"]], [\&cbDummy, $sess]);
ok(!defined($result));

# this get should work
my $cb7_done = 0;
$result = $sess->get([["sysDescr","0"]], [\&cb1, $sess]);
ok($result);

my $cb7_timed_out = 0;
SNMP::MainLoop(10, sub { $cb7_timed_out = 1; SNMP::finish(); });
ok($cb7_done && !$cb7_timed_out);

# #901: __snmp_xs_cb() must handle NULL pdu on NETSNMP_CALLBACK_OP_DISCONNECT
my $has_tcp = 0;
{
    my $srcdir = $ENV{'NETSNMP_SRC_DIR'} || "../..";
    for my $cf ("../../include/net-snmp/net-snmp-config.h",
                "$srcdir/include/net-snmp/net-snmp-config.h") {
        if (open(my $cfh, '<', $cf)) {
            while (<$cfh>) {
                if (/#define\s+NETSNMP_TRANSPORT_TCP_DOMAIN\b/) {
                    $has_tcp = 1;
                    last;
                }
            }
            close($cfh);
            last;
        }
    }
}
if ($has_tcp && eval { require IO::Socket::INET; 1 }) {
    my $srv = IO::Socket::INET->new(LocalAddr => '127.0.0.1',
                                    Listen    => 1,
                                    Proto     => 'tcp');
    ok(defined($srv));
    my $port = $srv ? $srv->sockport() : 0;
    my $disconnected = 0;
    my $tcp_timed_out = 0;
    my $tcp_sess = $port ? new SNMP::Session(
        DestHost   => "tcp:127.0.0.1:$port",
        Version    => 1,
        Community  => $comm,
        Timeout    => 500000,
        Retries    => 0) : undef;
    ok(defined($tcp_sess));
    if ($tcp_sess) {
        $tcp_sess->SNMP::_catch([sub {
            $disconnected++;
            SNMP::finish();
        }]);
        $tcp_sess->get([["sysDescr", "0"]], sub { });
        if (my $peer = $srv->accept()) {
            close($peer);
        }
        SNMP::MainLoop(2, sub { $tcp_timed_out = 1; SNMP::finish(); });
    }
    close($srv) if $srv;
    ok($disconnected >= 1 && !$tcp_timed_out);
    $tcp_sess = undef;
} else {
    skip("TCP transport or IO::Socket::INET unavailable", 1);
    skip("TCP transport or IO::Socket::INET unavailable", 1);
    skip("TCP transport or IO::Socket::INET unavailable", 1);
}

# Overdue request (*block == 0, tvp == {0, 0}) must not wait for MainLoop timeout.
if (eval { require IO::Socket::INET; 1 }) {
    my $sink = IO::Socket::INET->new(Proto     => 'udp',
                                     LocalAddr => '127.0.0.1');
    my $sink_port = $sink ? $sink->sockport() : 0;
    my ($ov_cb, $ov_to) = (0, 0);
    my $s_ov = $sink_port ? new SNMP::Session(DestHost   => '127.0.0.1',
                                              Version    => 1,
                                              Community  => $comm,
                                              RemotePort => $sink_port,
                                              Timeout    => 1000,
                                              Retries    => 1) : undef;
    my $ov_sent = defined($s_ov) ?
        $s_ov->get([["sysDescr", "0"]], sub { $ov_cb++; SNMP::finish(); }) :
        undef;
    if (defined($ov_sent)) {
        select(undef, undef, undef, 0.02);
        SNMP::MainLoop(5, sub { $ov_to = 1; SNMP::finish(); });
    }
    close($sink) if $sink;
    $s_ov = undef;
    ok(defined($ov_sent) && $ov_cb == 1 && $ov_to == 0);
} else {
    skip("IO::Socket::INET unavailable", 1);
}

# Traditional-mode MainLoop($tcp_sess, ...) must exit promptly when
# snmp_select_info() closes and frees the disconnected stream session.
if ($has_tcp && eval { require IO::Socket::INET; 1 }) {
    my $srv = IO::Socket::INET->new(LocalAddr => '127.0.0.1',
                                    Listen    => 1,
                                    Proto     => 'tcp');
    my $port = $srv ? $srv->sockport() : 0;
    my ($trad_disc, $trad_to) = (0, 0);
    my $tcp_trad = $port ? new SNMP::Session(
        DestHost   => "tcp:127.0.0.1:$port",
        Version    => 1,
        Community  => $comm,
        Timeout    => 500000,
        Retries    => 0) : undef;
    if ($tcp_trad && (my $peer = $srv->accept())) {
        $tcp_trad->SNMP::_catch([sub { $trad_disc++; }]);
        close($peer);
        SNMP::MainLoop($tcp_trad, 1, sub { $trad_to = 1; SNMP::finish(); });
    }
    close($srv) if $srv;
    ok($tcp_trad && $trad_disc >= 1 && !$trad_to);
    undef $tcp_trad;
} else {
    skip("TCP transport or IO::Socket::INET unavailable", 1);
}

# #900: MainLoop() in SNMP_API_SINGLE mode must handle NULL and valid sessions
{
    SNMP::_api_mode(SNMP::SNMP_API_SINGLE());
    SNMP::MainLoop();
    ok(1);

    my ($single_done, $single_timed_out) = (0, 0);
    my $s_single = new SNMP::Session(DestHost   => $agent_host,
                                     Version    => 1,
                                     Community  => $comm,
                                     RemotePort => $agent_port);
    $s_single->get([["sysDescr", "0"]], sub { $single_done++; SNMP::finish(); });
    SNMP::MainLoop($s_single, 2, sub { $single_timed_out = 1; SNMP::finish(); });
    ok($single_done == 1 && !$single_timed_out);

    # Invalid/missing/destroyed session handles must return cleanly without croaking.
    SNMP::_main_loop(0, 0, undef, undef);
    ok(1);

    my $bad_sess = new SNMP::Session(DestHost   => $agent_host,
                                     Version    => 1,
                                     Community  => $comm,
                                     RemotePort => $agent_port);
    delete $bad_sess->{SessPtr};
    SNMP::MainLoop($bad_sess);
    ok(1);

    # Closed session (after explicit undef) and forged pointer handles.
    my $tmp_sess = new SNMP::Session(DestHost   => $agent_host,
                                     Version    => 1,
                                     Community  => $comm,
                                     RemotePort => $agent_port);
    my $closed_addr = ${$tmp_sess->{SessPtr}};
    undef $tmp_sess;
    my $destroyed = bless(\$closed_addr, 'SnmpSessionPtr');
    SNMP::_main_loop(0, 0, undef, $destroyed);
    ok(1);

    my $forged = bless(\do { my $x = 12345 }, 'SnmpSessionPtr');
    SNMP::_main_loop(0, 0, undef, $forged);
    ok(1);

    my ($close_done, $close_timed_out) = (0, 0);
    my $s_close = new SNMP::Session(DestHost   => $agent_host,
                                    Version    => 1,
                                    Community  => $comm,
                                    RemotePort => $agent_port);
    $s_close->get([["sysDescr", "0"]], sub {
        $close_done++;
        delete $s_close->{SessPtr};
    });
    SNMP::MainLoop($s_close, 2, sub { $close_timed_out = 1; SNMP::finish(); });
    ok($close_done == 1 && !$close_timed_out);

    # snmp_main_loop() must return an empty list (XSRETURN_EMPTY) rather than
    # leaving input arguments (including a closed SessPtr SV) on the stack.
    my @ml_ret_null = SNMP::MainLoop();
    my @ml_ret_bad = SNMP::_main_loop(0, 0, undef, $bad_sess);
    my ($ret_outer_cb, $ret_inner_cb, $ret_outer_to, $ret_inner_to) =
        (0, 0, 0, 0);
    my $s_ret_outer = new SNMP::Session(DestHost   => $agent_host,
                                        Version    => 1,
                                        Community  => $comm,
                                        RemotePort => $agent_port);
    my $s_ret_inner = new SNMP::Session(DestHost   => $agent_host,
                                        Version    => 1,
                                        Community  => $comm,
                                        RemotePort => $agent_port);
    $s_ret_outer->get([["sysDescr", "0"]], sub {
        $ret_outer_cb++;
        $s_ret_outer->get([["sysDescr", "0"]], sub {
            $ret_outer_cb++;
            SNMP::finish();
        });
        $s_ret_inner->get([["sysDescr", "0"]], sub {
            $ret_inner_cb++;
            delete $s_ret_inner->{SessPtr};
        });
        SNMP::MainLoop($s_ret_inner, 2, sub {
            $ret_inner_to = 1;
            SNMP::finish();
        });
    });
    my @ml_ret_done = SNMP::MainLoop($s_ret_outer, 2, sub {
        $ret_outer_to = 1;
        SNMP::finish();
    });
    ok(@ml_ret_null == 0 && @ml_ret_bad == 0 && @ml_ret_done == 0 &&
       $ret_outer_cb == 2 && $ret_inner_cb == 1 &&
       !$ret_outer_to && !$ret_inner_to);

    # Nested MainLoop(): inner finish() must not abort outer loop, and inner
    # exit without finish() must not clear outer finish().
    my ($inner1_done, $inner1_to, $outer1_cb2, $outer1_to) = (0, 0, 0, 0);
    my $s_outer1 = new SNMP::Session(DestHost   => $agent_host,
                                     Version    => 1,
                                     Community  => $comm,
                                     RemotePort => $agent_port);
    my $s_inner1 = new SNMP::Session(DestHost   => $agent_host,
                                     Version    => 1,
                                     Community  => $comm,
                                     RemotePort => $agent_port);
    $s_outer1->get([["sysDescr", "0"]], sub {
        $s_inner1->get([["sysDescr", "0"]], sub {
            $inner1_done++;
            SNMP::finish();
        });
        SNMP::MainLoop($s_inner1, 2, sub { $inner1_to = 1; SNMP::finish(); });
        $s_outer1->get([["sysDescr", "0"]], sub {
            $outer1_cb2++;
            SNMP::finish();
        });
    });
    SNMP::MainLoop($s_outer1, 2, sub { $outer1_to = 1; SNMP::finish(); });
    ok($inner1_done == 1 && !$inner1_to && $outer1_cb2 == 1 && !$outer1_to);

    my ($outer2_cb1, $outer2_cb2, $outer2_to, $idle_done, $idle_to) =
        (0, 0, 0, 0, 0);
    my $s_outer2 = new SNMP::Session(DestHost   => $agent_host,
                                     Version    => 1,
                                     Community  => $comm,
                                     RemotePort => $agent_port);
    my $s_idle = new SNMP::Session(DestHost   => $agent_host,
                                   Version    => 1,
                                   Community  => $comm,
                                   RemotePort => $agent_port);
    $s_outer2->get([["sysDescr", "0"]], sub {
        $outer2_cb1++;
        SNMP::finish();
        $s_outer2->get([["sysDescr", "0"]], sub {
            $outer2_cb2++;
            SNMP::finish();
        });
        $s_idle->get([["sysDescr", "0"]], sub {
            $idle_done++;
            delete $s_idle->{SessPtr};
        });
        SNMP::MainLoop($s_idle, 2, sub { $idle_to = 1; SNMP::finish(); });
    });
    SNMP::MainLoop($s_outer2, 2, sub { $outer2_to = 1; SNMP::finish(); });
    ok($outer2_cb1 == 1 && $idle_done == 1 && !$idle_to &&
       $outer2_cb2 == 0 && !$outer2_to);

    # case 0: skip perl_callback after snmp_sess_timeout() calls finish().
    if (eval { require IO::Socket::INET; 1 }) {
        my $sink = IO::Socket::INET->new(Proto     => 'udp',
                                         LocalAddr => '127.0.0.1');
        my $sink_port = $sink ? $sink->sockport() : 0;
        my ($cb_after_finish, $req_timed_out, $send_ok, $wd_hit) =
            (0, 0, 1, 0);
        if ($sink_port) {
            for my $to_us (150, 210, 280, 360, 450, 700, 1000, 1500, 2500) {
                my ($sent, $done, $ticks) = (0, 0, 0);
                my $loop_start = time();
                my $s_to = new SNMP::Session(DestHost   => '127.0.0.1',
                                             Version    => 1,
                                             Community  => $comm,
                                             RemotePort => $sink_port,
                                             Timeout    => $to_us,
                                             Retries    => 0);
                last unless defined($s_to);
                SNMP::_main_loop(0, 1000, sub {
                    if ($done) {
                        $cb_after_finish = 1;
                        SNMP::finish();
                        return;
                    }
                    if (++$ticks > 2000 || time() - $loop_start >= 2) {
                        $wd_hit = 1;
                        SNMP::finish();
                        return;
                    }
                    if (!$sent) {
                        $sent = 1;
                        select(undef, undef, undef, 0.01);
                        my $res = $s_to->get([["sysDescr", "0"]], sub {
                            $done = 1;
                            $req_timed_out++;
                            SNMP::finish();
                        });
                        if (!defined($res)) {
                            $send_ok = 0;
                            SNMP::finish();
                        }
                    }
                }, $s_to->{SessPtr});
                $s_to = undef;
                last if $cb_after_finish || !$send_ok || $wd_hit;
            }
        }
        close($sink) if $sink;
        ok($send_ok && !$wd_hit && $req_timed_out > 0 && !$cb_after_finish);
    } else {
        skip("IO::Socket::INET unavailable", 1);
    }
}

if ($has_tcp && eval { require IO::Socket::INET; require Socket; 1 }) {
    local $SIG{PIPE} = 'IGNORE';
    my $srv = IO::Socket::INET->new(LocalAddr => '127.0.0.1',
                                    Listen    => 3,
                                    Proto     => 'tcp');
    my $port = $srv ? $srv->sockport() : 0;
    my ($keep_cb, $keep_rc) = (0, 1);
    my $s_keep = $port ? new SNMP::Session(
        DestHost   => "tcp:127.0.0.1:$port",
        Version    => 1,
        Community  => $comm,
        Timeout    => 500000,
        Retries    => 0) : undef;
    if ($s_keep && (my $p1 = $srv->accept())) {
        setsockopt($p1, Socket::SOL_SOCKET(), Socket::SO_LINGER(),
                   pack("II", 1, 0));
        close($p1);
        for (1..10) {
            select(undef, undef, undef, 0.02);
            $keep_rc = $s_keep->get([["sysDescr", "0"]], sub {
                $keep_cb++;
            });
            last unless defined($keep_rc);
        }
    }
    ok($s_keep && !defined($keep_rc) && $keep_cb >= 1 &&
       $s_keep->{ErrorNum} != 0);

    my ($drop_cb, $drop_rc) = (0, 1);
    my $s_drop = $port ? new SNMP::Session(
        DestHost   => "tcp:127.0.0.1:$port",
        Version    => 1,
        Community  => $comm,
        Timeout    => 500000,
        Retries    => 0) : undef;
    if ($s_drop && (my $p2 = $srv->accept())) {
        setsockopt($p2, Socket::SOL_SOCKET(), Socket::SO_LINGER(),
                   pack("II", 1, 0));
        close($p2);
        for (1..10) {
            select(undef, undef, undef, 0.02);
            $drop_rc = $s_drop->get([["sysDescr", "0"]], sub {
                $drop_cb++;
                delete $s_drop->{SessPtr};
            });
            last unless defined($drop_rc);
        }
    }
    ok($s_drop && !defined($drop_rc) && $drop_cb == 1 &&
       !exists($s_drop->{SessPtr}));

    my ($grow_cb, $grow_rc, $grow_n) = (0, 1, 0);
    my $s_grow = $port ? new SNMP::Session(
        DestHost   => "tcp:127.0.0.1:$port",
        Version    => 1,
        Community  => $comm,
        Timeout    => 500000,
        Retries    => 0) : undef;
    if ($s_grow && (my $p3 = $srv->accept())) {
        setsockopt($p3, Socket::SOL_SOCKET(), Socket::SO_LINGER(),
                   pack("II", 1, 0));
        close($p3);
        for (1..10) {
            select(undef, undef, undef, 0.02);
            $grow_rc = $s_grow->get([["sysDescr", "0"]], sub {
                $grow_cb++;
                $grow_n = sub { scalar @_ }->(1..10000);
            });
            last unless defined($grow_rc);
        }
    }
    close($srv) if $srv;
    ok($s_grow && !defined($grow_rc) && $grow_cb >= 1 && $grow_n == 10000);
} else {
    skip("TCP transport or IO::Socket::INET unavailable", 1);
    skip("TCP transport or IO::Socket::INET unavailable", 1);
    skip("TCP transport or IO::Socket::INET unavailable", 1);
}

# SNMPv3 REPORT must invoke the Perl callback exactly once (OP_SEC_ERROR)
# without double-freeing xs_cb_data or corrupting synch report errno.
{
    my ($rpt_cb, $rpt_timed_out) = (0, 0);
    my $s_rpt = new SNMP::Session(DestHost   => $agent_host,
                                  Version    => 3,
                                  SecLevel   => 'noAuthNoPriv',
                                  SecName    => $bad_sec_name,
                                  RemotePort => $agent_port,
                                  Timeout    => 500000,
                                  Retries    => 0);
    if (defined($s_rpt)) {
        $s_rpt->get([["sysDescr", "0"]], sub {
            $rpt_cb++;
            SNMP::finish();
        });
        SNMP::MainLoop($s_rpt, 2, sub { $rpt_timed_out = 1; SNMP::finish(); });
    }
    ok(defined($s_rpt) && $rpt_cb == 1 && !$rpt_timed_out);

    my $s_sync_rpt = new SNMP::Session(DestHost   => $agent_host,
                                       Version    => 3,
                                       SecLevel   => 'noAuthNoPriv',
                                       SecName    => $bad_sec_name,
                                       RemotePort => $agent_port,
                                       Timeout    => 500000,
                                       Retries    => 0);
    my $v3_val = defined($s_sync_rpt) ?
        $s_sync_rpt->get([["sysDescr", "0"]]) : 'unexpected';
    ok(defined($s_sync_rpt) && !defined($v3_val) &&
       $s_sync_rpt->{ErrorStr} =~ /Unknown user name/i);
}

snmptest_cleanup();

exit 0;

sub cb1{
    my $sess = shift;
    my $vlist = shift;

    ok(defined($vlist));
    my $tag = $vlist->[0]->tag;
    ok($tag eq 'sysDescr');
    my $val = $vlist->[0]->val;
    ok(defined $val);
    my $iid = $vlist->[0]->iid;
    my $type = $vlist->[0]->type;
    ok($type eq 'OCTETSTR');
    my $res = $sess->getnext([["sysDescr",0]], [\&cb2, $sess]);
    ok ($res);
    SNMP::finish() unless $res;
} # end of cb1

sub cb2{
    my $sess = shift;
    my $vlist = shift;

    ok(defined($vlist));
    ok(ref($vlist->[0]) =~ /Varbind/);
    ok($vlist->[0][0] eq 'sysObjectID');
    my $res = $sess->get([[".1.3.6.1.2.1.1.1.0"]], [\&cb3, $sess]);
    ok($res);
    SNMP::finish() unless $res;
} # end of cb2

sub cb3{
    my $sess = shift;
    my $vlist = shift;

    ok(defined($vlist));

    ok($vlist->[0][0] eq 'sysDescr');

    my $res = $sess->getnext([["sysDescr",0]], [\&cb4, $sess]);
    ok($res);
    SNMP::finish() unless $res;
} # end of cb3

sub cb4{
    my $sess = shift;
    my $vlist = shift;

    ok(defined $vlist);
    my $res = $sess->set("sysDescr.0", "hahaha", [\&cb5, $sess]);
    ok(defined $res);
    SNMP::finish() unless defined($res);
} # end of cb4

sub cb5{
    my $sess = shift;
    my $vlist = shift;

    ok(defined($vlist));

    my $res = $sess->set("sysORID.1", ".1.3.6.1.2.1.1.1", [\&cb6, $sess]);
    ok(defined $res);
    SNMP::finish() unless defined($res);
} # end of cb5

sub cb6{
    my $sess = shift;
    my $vlist = shift;
    my $tag = $vlist->[0]->tag;
    my $val = $vlist->[0]->val;

    ok($tag =~ /^sysORID/);
# create list of varbinds for GETS, val field can be null or omitted
    my $vars =
	new SNMP::VarList (
			   ['sysDescr', '0', ''],
			   ['sysObjectID', '0'],
			   ['sysUpTime', '0'],
			   ['sysContact', '0'],
			   ['sysName', '0'],
			   ['sysLocation', '0'],
			   ['sysServices', '0'],
			   ['ifNumber', '0'],
			   ['ifDescr', '1'],
			   ['ifSpeed', '1'],
			   ['snmpInPkts', '0'],
			   ['snmpInBadVersions', '0'],
			   ['snmpInBadCommunityNames', '0'],
			   ['snmpInBadCommunityUses', '0'],
			   ['snmpInASNParseErrs', '0'],
			   ['snmpEnableAuthenTraps', '0'],
			   ['sysORID', '1'],
			   ['sysORDescr', '1'],
			   ['sysORUpTime', '1'],
			   ['sysORLastChange', '0'],
			   ['ipInHdrErrors', '0'],
			   ['ipDefaultTTL', '0'],
			   ['ipInHdrErrors', '0'],
			   );
    my $res = $sess->get($vars, [\&cb7, $sess]);
    ok(defined $res);
    SNMP::finish() unless defined($res);
} # end of cb6

sub cb7{
    my $sess = shift;
    my $vlist = shift;


    my $tag = $vlist->[0]->tag;
    my $val = $vlist->[0]->val;

    ok(@{$vlist} == 23);

    $cb7_done = 1;
    SNMP::finish();
} # end of cb7

sub cbDummy {
    warn("error: this should not get called");
}

