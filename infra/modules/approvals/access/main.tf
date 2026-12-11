# SPDX-License-Identifier: BUSL-1.1
# Cloudflare Access in front of one tenant's approval site (design §3.7, §8.3).
# The only infra that knows Access exists; shapes as applied for the phase 0
# device kit (spikes/device-kit/infra/main.tf).

terraform {
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.40"
    }
  }
}

# 1. The whole host: sign-in required. The Worker verifies the token itself.
resource "cloudflare_zero_trust_access_application" "site" {
  account_id                = var.account_id
  name                      = var.name
  domain                    = var.host
  type                      = "self_hosted"
  session_duration          = var.session_duration
  app_launcher_visible      = false
  auto_redirect_to_identity = true
  allowed_idps              = var.allowed_idp_ids
}

resource "cloudflare_zero_trust_access_policy" "site" {
  account_id     = var.account_id
  application_id = cloudflare_zero_trust_access_application.site.id
  name           = "${var.name} allow"
  precedence     = 1
  decision       = "allow"

  include {
    email = var.allowed_emails
  }
}

# 2. Static paths: bypass, so service-worker updates and manifest/icon fetches
#    work without a session (design §5.6). The infra mirror of the routes the
#    Worker marks public. Access applies the more specific path.
resource "cloudflare_zero_trust_access_application" "static" {
  account_id           = var.account_id
  name                 = "${var.name}-static"
  type                 = "self_hosted"
  app_launcher_visible = false

  dynamic "destinations" {
    for_each = ["sw.js", "manifest.webmanifest", "icons/*"]
    content {
      uri = "${var.host}/${destinations.value}"
    }
  }
}

resource "cloudflare_zero_trust_access_policy" "static" {
  account_id     = var.account_id
  application_id = cloudflare_zero_trust_access_application.static.id
  name           = "${var.name} static bypass"
  precedence     = 1
  decision       = "bypass"

  include {
    everyone = true
  }
}

# 3. Device API: bypass, because `pp` has no browser session (phase 4b D1).
#    The Workers authenticate /device/v1/* requests by signature (hello is
#    unsigned); Access applies the more specific path. Only with device_api
#    (default true); without it /device/v1/* stays behind the site application.
resource "cloudflare_zero_trust_access_application" "device" {
  count = var.device_api ? 1 : 0

  account_id           = var.account_id
  name                 = "${var.name}-device"
  type                 = "self_hosted"
  app_launcher_visible = false

  dynamic "destinations" {
    for_each = ["device/v1/*"]
    content {
      uri = "${var.host}/${destinations.value}"
    }
  }
}

resource "cloudflare_zero_trust_access_policy" "device" {
  count = var.device_api ? 1 : 0

  account_id     = var.account_id
  application_id = cloudflare_zero_trust_access_application.device[0].id
  name           = "${var.name} device bypass"
  precedence     = 1
  decision       = "bypass"

  include {
    everyone = true
  }
}

# The device resources had no count before device_api: these keep the
# existing deployments' state addresses, so their plan shows no change.
moved {
  from = cloudflare_zero_trust_access_application.device
  to   = cloudflare_zero_trust_access_application.device[0]
}

moved {
  from = cloudflare_zero_trust_access_policy.device
  to   = cloudflare_zero_trust_access_policy.device[0]
}

# 4. Optional: /admin requires an admin group (design §3.5). Access applies
#    only the most specific matching application, so this policy replaces the
#    site policy on /admin; it therefore requires the allowed emails again as
#    well as including the admin groups. `require` rules are ANDed and an
#    email rule holds one address, so `require { email = [a, b] }` would admit
#    nobody: the emails go into one Access group (OR inside it) and the policy
#    requires that group (one rule). The directory role stays the check the
#    Worker makes.
#    Creating this group needs the Access Groups Write grant. The infra token
#    (infra/create-infra-token.sh) holds Organizations, Identity Providers, and
#    Groups Read only: add "Access: Organizations, Identity Providers, and
#    Groups Write" to its grant and re-run that script before the first apply
#    that sets admin_group_ids, or that apply fails at the Cloudflare API (Q16).
resource "cloudflare_zero_trust_access_group" "allowed" {
  count = length(var.admin_group_ids) > 0 ? 1 : 0

  account_id = var.account_id
  name       = "${var.name} allowed"

  include {
    email = var.allowed_emails
  }
}

resource "cloudflare_zero_trust_access_application" "admin" {
  count = length(var.admin_group_ids) > 0 ? 1 : 0

  account_id                = var.account_id
  name                      = "${var.name}-admin"
  type                      = "self_hosted"
  session_duration          = var.session_duration
  app_launcher_visible      = false
  auto_redirect_to_identity = true
  allowed_idps              = var.allowed_idp_ids

  dynamic "destinations" {
    for_each = ["admin", "admin/*"]
    content {
      uri = "${var.host}/${destinations.value}"
    }
  }
}

resource "cloudflare_zero_trust_access_policy" "admin" {
  count = length(var.admin_group_ids) > 0 ? 1 : 0

  account_id     = var.account_id
  application_id = cloudflare_zero_trust_access_application.admin[0].id
  name           = "${var.name} admin allow"
  precedence     = 1
  decision       = "allow"

  include {
    group = var.admin_group_ids
  }

  require {
    group = [cloudflare_zero_trust_access_group.allowed[0].id]
  }
}
