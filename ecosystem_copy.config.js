module.exports = {
  apps : [{
    name: 'Config-Server',
    script: 'server.js',
    instances : '1',
    exec_mode : "cluster",
    max_memory_restart: '1G',
    autorestart: true,
    env: {
        "NODE_ENV": "production",
        "NODE_NO_WARNINGS": 1
    }
  }]
};
