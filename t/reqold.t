# -*- mode: cperl; eval: (follow-mode); -*-

########################################################
# rebuilding of a deleted entry from the reqOld values #
########################################################

use strict;
use warnings;

use Test::More;

use App::Regather;

{
  package Local::Logg;
  sub new { bless { msg => [] }, shift }
  sub cc  { my ( $self, %args ) = @_; push @{$self->{msg}}, sprintf( $args{fm}, @{$args{ls}} ) }
}

my $dn = 'uid=john,authorizedService=mail@foo.bar,ou=People,dc=umidb';

sub rebuild {
  my $log      = Local::Logg->new;
  my $regather = bless { _opt => { l => $log } }, 'App::Regather';
  return ( $regather->entry_from_reqOld( $dn, [ @_ ] ), $log->{msg} );
}

my %sieve = ( 'single-line'      => 'keep;',
	      'two-line'         => "require \"fileinto\";\r\nkeep;",
	      'blank-line'       => "require \"fileinto\";\r\n\r\nkeep;",
	      'trailing newline' => "keep;\n",
	      'folded'           => "if true {\n  keep;\n}",
	      'uid: other'       => "keep;\nuid: other",
	      ';binary: in text' => "# a;binary: b\nkeep;",
	      'leading space'    => '  keep;',
	      'empty'            => '', );

foreach my $name ( sort keys %sieve ) {
  my ( $entry, $msg ) = rebuild( 'objectClass: account',
				 'objectClass: posixAccount',
				 'uid: john',
				 'mu-sieveOnReceive: ' . $sieve{$name},
				 'homeDirectory: /home/john' );
  subtest "$name value" => sub {
    is( $entry->dn, $dn, 'dn' );
    is_deeply( [ $entry->get_value('mu-sieveOnReceive') ], [ $sieve{$name} ], 'value is kept as is' );
    is_deeply( [ $entry->get_value('uid') ], [ 'john' ], 'uid is not changed' );
    is_deeply( [ $entry->get_value('objectClass') ], [ qw( account posixAccount ) ], 'all values of an attribute' );
    is( $entry->get_value('homeDirectory'), '/home/john', 'attribute after it' );
    is_deeply( $msg, [], 'nothing is logged' );
  };
}

{
  my ( $entry, $msg ) = rebuild( 'cn: crl', "certificateRevocationList;binary: \x30\x82\n\n\x00\xff" );
  ok( $entry->exists('certificateRevocationList;binary'), ';binary attribute exists' );
  is( $entry->get_value('certificateRevocationList;binary'), 'stub', ';binary value is replaced' );
  is_deeply( $msg, [], 'nothing is logged' );
}

{
  my ( $entry, $msg ) = rebuild( 'uid: john', 'no separator', 'cn: John' );
  is_deeply( [ sort $entry->attributes ], [ qw( cn uid ) ], 'value which can not be split is skipped' );
  is( scalar @{$msg}, 1, 'and logged once' );
  like( $msg->[0], qr/\Q$dn\E/, 'with the dn' );
  unlike( $msg->[0], qr/no separator/, 'without the value' );
}

done_testing;
