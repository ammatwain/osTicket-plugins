<?php
set_include_path(get_include_path().PATH_SEPARATOR.dirname(__file__).'/include');
return array(
    'id' =>             'auth:mix', # notrans
    'version' =>        '0.1.0',
    'name' =>           /* trans */ 'Mixed HTTP Passthru + LDAP Authentication',
    'author' =>         'Custom',
    'description' =>    /* trans */ 'Allows HTTP passthru sign-on for existing local
        users and LDAP self-authentication / self-lookup without fixed bind
        credentials',
    'url' =>            'http://www.osticket.com/plugins/auth/mix',
    'plugin' =>         'authentication.php:AuthMixPlugin',
    'map' => array(
        'pear-pear.php.net/net_ldap2' => 'include'
    ),
);

?>
