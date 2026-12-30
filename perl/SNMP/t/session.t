#!./perl

use strict;
use warnings;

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
        print "1..0 # Skip session.t: required modules (vacm_conf/system_mib) not supported by agent\n";
        exit 0;
    }
}

BEGIN {
    eval "use Cwd qw(abs_path)";
}
use Test;
BEGIN { plan tests => 22}
use SNMP;
require "t/startagent.pl";
use vars qw($agent_host $agent_port $auth_pass $bad_auth_pass $bad_priv_pass
            $bad_sec_name $bad_version $comm $comm2 $priv_pass $sec_name);

$SNMP::debugging = 0;

# create list of varbinds for GETS, val field can be null or omitted
my $vars = new SNMP::VarList (
			   ['sysDescr', '0', ''],
			   ['sysContact', '0'],
			   ['sysName', '0'],
			   ['sysLocation', '0'],
			   ['sysServices', '0'],
			   ['ifNumber', '0'],
			   ['ifDescr', '1'],
			   ['ifSpeed', '1'],
			  );

#########################== 1 ===#########################################
# Create a bogus session, undef means the host can't be found.
# removed! this test can hang for a long time if DNS is not functioning
# my $s1 = new SNMP::Session (DestHost => $bad_host );
# ok(!defined($s1));
#print("\n");
#####################== 2 ====############################################
# Fire up a session.
    my $s2 =
    new SNMP::Session (DestHost=>$agent_host, Community=>$comm,
		       RemotePort=>$agent_port);
    ok(defined($s2));
######################==  3 ==== ##########################################

# Fire up a V3 session 
my $s3 = new SNMP::Session (Version => 3 , RemotePort => $agent_port, 
			    SecName => $sec_name );
ok(defined($s3));
#print STDERR "Error string1 = $s3->{ErrorStr}:$s3->{ErrorInd}\n";
#print("\n");
#####################=== 4 ====###########################################
#create a V3 session with an IP address/port not running an agent
my $s4 = new SNMP::Session (Version => 3, RemotePort => 1002, Retries => 0);
ok(defined($s4));
#print STDERR "Error string1 = $s4->{ErrorStr}:$s4->{ErrorInd}\n";
#print("\n");
######################  5  ###########################################
#create a session with bad version
my $s5 = new SNMP::Session (Version=>$bad_version);
ok(!defined($s5));
#print("\n");
########################  6  ########################################
#Test for v3 session creation success
my $s6 = new SNMP::Session (Version => 3, RemotePort => $agent_port,
			    SecLevel => 'authPriv', 
			    SecName => $sec_name, 
			    PrivPass => $priv_pass, 
			    AuthPass => $auth_pass);
ok(defined($s6));
#print STDERR "Error string2 = $s6->{ErrorStr}:$s6->{ErrorInd}\n";
#print("\n");
#####################  7  ############################################

# #458: verify SnmpSessionPtr::DESTROY frees sessions and sockets
{
    my $prev_mode = SNMP::_api_mode();
    my $s_trad = new SNMP::Session(DestHost => $agent_host,
                                   Version => 1,
                                   Community => $comm,
                                   RemotePort => $agent_port);
    die "failed to create traditional session" unless defined($s_trad);

    open(my $f_before, "<", $0) or die "open: $!";
    my $base_fd = fileno($f_before);
    close($f_before);

    for (1..32) {
        my $tmp = new SNMP::Session(DestHost => $agent_host,
                                    Community => $comm,
                                    RemotePort => $agent_port);
        die "failed to create session" unless defined($tmp);
    }
    open(my $f_after, "<", $0) or die "open: $!";
    my $after_fd = fileno($f_after);
    close($f_after);
    skip($^O eq 'MSWin32' ? "Win32 SOCKET handles do not map to CRT fds" : "",
         $after_fd < $base_fd + 5);

    {
        my ($probe_sock, $rx_port);
        eval {
            require IO::Socket::INET;
            $probe_sock = IO::Socket::INET->new(LocalAddr => '127.0.0.1',
                                                LocalPort => 0,
                                                Proto     => 'udp');
            if ($probe_sock) {
                $rx_port = $probe_sock->sockport();
                close($probe_sock);
            }
        };
        my ($cb_alive, $dtor_during_cb, $peer_addr, $inf_reply) = (0, 0, '', '');
        {
            package _T_CatchObj;
            sub on_cb {
                my ($self, $traplist) = @_;
                $peer_addr = defined($traplist->[1]) ? $traplist->[1] : '';
                $self->{sess}->SNMP::_catch(undef);
                $cb_alive = ($self->{tag} eq 'alive' && !$dtor_during_cb) ? 1 : 0;
            }
            sub DESTROY { $dtor_during_cb++; }
        }
        my $rx = $rx_port ? new SNMP::Session(DestHost   => "127.0.0.1:$rx_port",
                                              LocalPort  => $rx_port,
                                              Version    => 2,
                                              Community  => 'public',
                                              Timeout    => 1000000,
                                              Retries    => 0) : undef;
        my $tx = $rx_port ? new SNMP::Session(DestHost   => '127.0.0.1',
                                              RemotePort => $rx_port,
                                              Version    => 2,
                                              Community  => 'public',
                                              Timeout    => 500000,
                                              Retries    => 0) : undef;
        if ($rx && $tx) {
            $rx->SNMP::_catch([bless({ sess => $rx, tag => 'alive' }, '_T_CatchObj'),
                               'on_cb']);
            $tx->inform(uptime => 123, trapoid => 'coldStart',
                        [['sysContact', 0, 'a']], sub {
                $inf_reply = defined($_[0]) ? 'ok' : '';
                SNMP::finish();
            });
            SNMP::MainLoop(2);
        }
        undef $rx;
        undef $tx;
        skip(!$rx_port ? "IO::Socket::INET unavailable" : "",
             $cb_alive == 1 && $dtor_during_cb == 1);
        skip(!$rx_port ? "IO::Socket::INET unavailable" : "",
             length($peer_addr) > 0 && $inf_reply eq 'ok');
    }

    SNMP::_api_mode(SNMP::SNMP_API_SINGLE());
    for (1..32) {
        my $tmp = new SNMP::Session(DestHost => $agent_host,
                                    Community => $comm,
                                    RemotePort => $agent_port);
        die "failed to create single session" unless defined($tmp);
    }
    open(my $f_single, "<", $0) or die "open: $!";
    my $single_fd = fileno($f_single);
    close($f_single);
    skip($^O eq 'MSWin32' ? "Win32 SOCKET handles do not map to CRT fds" : "",
         $single_fd < $base_fd + 5);

    # Traditional session opened before api_mode=SINGLE keeps using traditional
    # API calls (including update()), and update() works in single mode too.
    $s_trad->update(Timeout => 1500000);
    my $trad_val = $s_trad->get(['sysDescr', '0']);
    ok(defined($trad_val));

    my $s_single_upd = new SNMP::Session(DestHost => $agent_host,
                                         Version => 1,
                                         Community => $comm,
                                         RemotePort => $agent_port);
    $s_single_upd->update(Timeout => 1500000) if defined($s_single_upd);
    ok(defined($s_single_upd) && defined($s_single_upd->get(['sysDescr', '0'])));

    my $dtor_reentered = 0;
    {
        package _T_CatchGuard;
        sub DESTROY {
            my $self = shift;
            $dtor_reentered++;
            $self->{sess}->SNMP::_catch(undef);
        }
    }
    my $guard = bless { sess => $s_trad }, '_T_CatchGuard';
    $s_trad->SNMP::_catch([sub { }, $guard]);
    undef $guard;
    $s_trad->SNMP::_catch(undef);
    ok($dtor_reentered == 1);

    {
        my ($probe_sock, $rx_port);
        eval {
            require IO::Socket::INET;
            $probe_sock = IO::Socket::INET->new(LocalAddr => '127.0.0.1',
                                                LocalPort => 0,
                                                Proto     => 'udp');
            if ($probe_sock) {
                $rx_port = $probe_sock->sockport();
                close($probe_sock);
            }
        };
        my ($s_peer, $s_reply) = ('', '');
        my $rx = $rx_port ? new SNMP::Session(DestHost   => "127.0.0.1:$rx_port",
                                              LocalPort  => $rx_port,
                                              Version    => 2,
                                              Community  => 'public',
                                              Timeout    => 1000000,
                                              Retries    => 0) : undef;
        my $tx = $rx_port ? new SNMP::Session(DestHost   => '127.0.0.1',
                                              RemotePort => $rx_port,
                                              Version    => 2,
                                              Community  => 'public',
                                              Timeout    => 500000,
                                              Retries    => 0) : undef;
        if ($rx && $tx) {
            $rx->SNMP::_catch(sub {
                my $traplist = shift;
                $s_peer = defined($traplist->[1]) ? $traplist->[1] : '';
                SNMP::finish();
            });
            $tx->inform(uptime => 123, trapoid => 'coldStart',
                        [['sysContact', 0, 'a']], sub {
                $s_reply = defined($_[0]) ? 'ok' : '';
                SNMP::finish();
            });
            SNMP::MainLoop($rx, 2);
            SNMP::MainLoop($tx, 2);
        }
        undef $rx;
        undef $tx;
        skip(!$rx_port ? "IO::Socket::INET unavailable" : "",
             length($s_peer) > 0 && $s_reply eq 'ok');
    }

    ok(SNMP::_catch(undef, sub { }) == 0 &&
       SNMP::_catch([], sub { }) == 0 &&
       SNMP::_catch({}, sub { }) == 0 &&
       SNMP::_catch({ SessPtr => undef }, sub { }) == 0);
    ok($s2->SNMP::_catch(sub { }) == 1 &&
       $s2->SNMP::_catch(undef) == 1);

    # Re-entrant DESTROY during truthy SNMP::_catch() must not UAF closed
    # sessions or overwrite callbacks installed by the destructor.
    {
        my ($del_dtor, $inner_dtor) = (0, 0);
        {
            package _T_CatchDeletePtr;
            sub DESTROY {
                ${$_[0]->{cnt}}++;
                delete $_[0]->{sess}{SessPtr};
            }
            package _T_CatchCounter;
            sub DESTROY { ${$_[0]->{cnt}}++; }
            package _T_CatchReinstall;
            sub DESTROY {
                my $c = bless { cnt => $_[0]->{inner_cnt} }, '_T_CatchCounter';
                $_[0]->{sess}->SNMP::_catch([sub { }, $c]);
            }
        }
        my $s_del = new SNMP::Session(DestHost => $agent_host,
                                      Version => 1,
                                      Community => $comm,
                                      RemotePort => $agent_port);
        my $g_del = bless { sess => $s_del, cnt => \$del_dtor },
                          '_T_CatchDeletePtr';
        $s_del->SNMP::_catch([sub { }, $g_del]);
        undef $g_del;
        my $rc_del = $s_del->SNMP::_catch(sub { });
        ok($rc_del == 1 && $del_dtor == 1 && !exists($s_del->{SessPtr}));

        my $s_re = new SNMP::Session(DestHost => $agent_host,
                                     Version => 1,
                                     Community => $comm,
                                     RemotePort => $agent_port);
        my $g_re = bless { sess => $s_re, inner_cnt => \$inner_dtor },
                         '_T_CatchReinstall';
        $s_re->SNMP::_catch([sub { }, $g_re]);
        undef $g_re;
        my $rc_re = $s_re->SNMP::_catch(sub { });
        $s_re->SNMP::_catch(undef);
        ok($rc_re == 1 && $inner_dtor == 1);
    }

    # All XS entry points must validate SessPtr instead of dereferencing NULL
    # or non-hash references.
    {
        my $null_ptr = 0;
        my $bad_ok = 1;
        for my $bad (undef, [], {}, { SessPtr => undef },
                     { SessPtr => \$null_ptr }) {
            $bad_ok = 0 if defined SNMP::_update_session($bad, '2c', 'public',
                                                       '127.0.0.1', 0, 1,
                                                       1000000);
            $bad_ok = 0 if defined SNMP::_set($bad, [['sysContact', 0, 'x']],
                                              undef);
            $bad_ok = 0 if defined SNMP::_get($bad, 0, [['sysDescr', 0]],
                                              undef);
            $bad_ok = 0 if defined SNMP::_getnext($bad, [['sysDescr', 0]],
                                                  undef);
            $bad_ok = 0 if defined SNMP::_getbulk($bad, 0, 1,
                                                  [['sysDescr', 0]], undef);
            my @bw = SNMP::_bulkwalk($bad, 0, 1, [['sysDescr', 0]], undef);
            $bad_ok = 0 if @bw && defined $bw[0];
            $bad_ok = 0 if defined SNMP::_trapV1($bad, '1.3.6.1.4.1.8072',
                                                 '127.0.0.1', 0, 0, 0, []);
            $bad_ok = 0 if defined SNMP::_trapV2($bad, '0', 'coldStart', []);
            $bad_ok = 0 if defined SNMP::_inform($bad, '0', 'coldStart', [],
                                                 undef);
        }
        ok($bad_ok);

        my $s_gone = new SNMP::Session(DestHost => $agent_host,
                                       Version => 1,
                                       Community => $comm,
                                       RemotePort => $agent_port);
        delete $s_gone->{SessPtr};
        my $gone_ok = 1;
        $gone_ok = 0 if defined $s_gone->update(Timeout => 1500000);
        $gone_ok = 0 if defined $s_gone->set([['sysContact', 0, 'x']]);
        $gone_ok = 0 if defined $s_gone->get(['sysDescr', 0]);
        $gone_ok = 0 if defined $s_gone->getnext(['sysDescr', 0]);
        $gone_ok = 0 if defined $s_gone->getbulk(0, 1, [['sysDescr', 0]]);
        my @bw_gone = $s_gone->bulkwalk(0, 1, [['sysDescr', 0]]);
        $gone_ok = 0 if @bw_gone && defined $bw_gone[0];
        $gone_ok = 0 if defined SNMP::_trapV1($s_gone, '1.3.6.1.4.1.8072',
                                              '127.0.0.1', 0, 0, 0, []);
        $gone_ok = 0 if defined SNMP::_trapV2($s_gone, '0', 'coldStart', []);
        $gone_ok = 0 if defined SNMP::_inform($s_gone, '0', 'coldStart', [],
                                             undef);
        ok($gone_ok && !exists($s_gone->{SessPtr}));

        # Non-array varlist references must be rejected cleanly by trapV1/trapV2
        my $bad_var = !defined(SNMP::_trapV1($s2, '1.3.6.1.4.1.8072',
                                             '127.0.0.1', 0, 0, 0, { a => 1 })) &&
                      !defined(SNMP::_trapV2($s2, '0', 'coldStart', { a => 1 }));
        ok($bad_var);
    }

    # SNMP_API_SINGLE stream-disconnect MainLoop must preserve caller-owned
    # single sessions across snmp_sess_select_info() without double-free.
    {
        my $has_tcp = 0;
        for my $cfg ("../../include/net-snmp/net-snmp-config.h",
                     "../include/net-snmp/net-snmp-config.h",
                     "include/net-snmp/net-snmp-config.h") {
            if (open(my $cfh, "<", $cfg)) {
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
        if ($has_tcp && eval { require IO::Socket::INET; 1 }) {
            my $srv = IO::Socket::INET->new(LocalAddr => '127.0.0.1',
                                            Listen    => 1,
                                            Proto     => 'tcp');
            my $port = $srv ? $srv->sockport() : 0;
            my $disc = 0;
            my $tcp_s = $port ? new SNMP::Session(
                DestHost   => "tcp:127.0.0.1:$port",
                Version    => 1,
                Community  => $comm,
                Timeout    => 500000,
                Retries    => 0) : undef;
            if ($tcp_s && (my $peer = $srv->accept())) {
                $tcp_s->SNMP::_catch([sub { $disc++; }]);
                close($peer);
                SNMP::MainLoop($tcp_s, 2, sub { SNMP::finish(); });
            }
            close($srv) if $srv;
            ok($tcp_s && $disc >= 1 && exists($tcp_s->{SessPtr}));
            undef $tcp_s;
        } else {
            skip("TCP transport or IO::Socket::INET unavailable", 1);
        }
    }

    # Sparse varlist holes and non-array elements must not dereference NULL
    # or treat hashes/scalars as AVs across XS request/response handlers.
    {
        my $sp_v1 = new SNMP::Session(
            DestHost   => $agent_host,
            RemotePort => $agent_port,
            Version    => 1,
            Community  => $comm,
            Timeout    => 50000,
            Retries    => 0);
        my $sp_v2 = new SNMP::Session(
            DestHost   => $agent_host,
            RemotePort => $agent_port,
            Version    => 2,
            Community  => $comm2,
            Timeout    => 50000,
            Retries    => 0);
        my @sparse_bad;
        $sparse_bad[1] = { bad => 1 };
        my @sparse_mix;
        $sparse_mix[0] = ['sysDescr', 0];
        $sparse_mix[2] = ['sysContact', 0];

        my $sparse_ok = 1;
        if (!$sp_v1 || !$sp_v2) {
            $sparse_ok = 0;
        } else {
            my @g = SNMP::_get($sp_v2, 0, \@sparse_mix, undef);
            $sparse_ok = 0 unless @g == 2 && defined($g[0]) && !defined($g[1]);

            my @g_hash = SNMP::_get($sp_v2, 0, [{ bad => 1 }, ['sysDescr', 0]],
                                    undef);
            $sparse_ok = 0 unless @g_hash == 1 && !defined($g_hash[0]);

            my @gn = SNMP::_getnext($sp_v2, \@sparse_mix, undef);
            $sparse_ok = 0 unless @gn == 2 && defined($gn[0]) && !defined($gn[1]);

            my @gb = SNMP::_getbulk($sp_v2, 0, 1, \@sparse_mix, undef);
            $sparse_ok = 0 unless @gb >= 1 && defined($gb[0]);

            my @bw = SNMP::_bulkwalk($sp_v2, 0, 1, \@sparse_bad, undef);
            $sparse_ok = 0 unless !defined($bw[0]) && $sp_v2->{ErrorNum};

            SNMP::_set($sp_v2, \@sparse_bad, undef);
            SNMP::_trapV1($sp_v1, '1.3.6.1.4.1.8072', 'localhost', 6, 1, '0',
                          \@sparse_bad);
            SNMP::_trapV2($sp_v2, '0', 'coldStart', \@sparse_bad);
            SNMP::_inform($sp_v2, '0', 'coldStart', \@sparse_bad, undef);
        }
        ok($sparse_ok);
    }

    SNMP::_api_mode($prev_mode);
}

snmptest_cleanup();
