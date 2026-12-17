![CrowdSec Toolbox logo](https://raw.githubusercontent.com/Gill-Bates/crowdsec-toolbox/main/.github/img/crowdsec_toolbox_black.svg)

# CrowdSec Toolbox in Docker

Two independent tools that act on CrowdSec decisions, built for `linux/amd64` and `linux/arm64`. The abuse reporter sends an X-ARF abuse report to the responsible network contact; the metrics exporter writes the decisions to InfluxDB 2.x or QuestDB. Both read the CrowdSec Local API and need no Docker socket.

> **Note:** CrowdSec Toolbox is an independent community project, not affiliated with or endorsed by CrowdSec.

## Get started

Follow the [Docker guide](https://gill-bates.github.io/crowdsec-toolbox/getting-started/docker/): copy `settings.env.example` to `settings.env`, fill it in and start the container with `docker compose up -d`.

## Tags

| Tag | Use it for |
| --- | --- |
| `abuse-reporter-latest` | Following the newest abuse reporter release |
| `metrics-exporter-latest` | Following the newest metrics exporter release |
| `<tool>-<version>`, for example `abuse-reporter-1.1.0` | The newest release only: older version tags are removed after each stable release |

There is no bare `latest` tag.

## Links

- [Documentation: configuration, delivery, dashboards and troubleshooting](https://gill-bates.github.io/crowdsec-toolbox/)
- [Docker Compose file of the abuse reporter](https://github.com/Gill-Bates/crowdsec-toolbox/blob/main/crowdsec-abuse-reporter/docker/docker-compose.yml)
- [Docker Compose file of the metrics exporter](https://github.com/Gill-Bates/crowdsec-toolbox/blob/main/crowdsec-metrics-exporter/docker/docker-compose.yml)
- [Releases](https://github.com/Gill-Bates/crowdsec-toolbox/releases)
- [Source repository](https://github.com/Gill-Bates/crowdsec-toolbox)

## License

CrowdSec Toolbox is released under the [Mozilla Public License 2.0](https://github.com/Gill-Bates/crowdsec-toolbox/blob/main/LICENSE).

The images also contain proprietary `gillbates-*` libraries as compiled modules. They are licensed under the Gill-Bates Proprietary Non-Commercial Software License: personal, non-commercial use as part of these images is allowed, any commercial use needs prior written permission. Their license texts ship inside the images, in the `*.dist-info/licenses` directory of each package.

[![Buy Me A Beer](https://img.buymeacoffee.com/button-api/?text=Buy%20me%20a%20beer&emoji=%F0%9F%8D%BA&slug=tnsteinerx&button_colour=FFDD00&font_colour=000000&font_family=Cookie&outline_colour=000000&coffee_colour=ffffff)](https://www.buymeacoffee.com/tnsteinerx)
