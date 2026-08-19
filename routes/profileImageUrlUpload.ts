/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns/promises'
import net from 'node:net'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlStr)

    // 1. Check protocol
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }

    let hostname = parsedUrl.hostname
    if (hostname.endsWith('.')) {
      hostname = hostname.slice(0, -1)
    }

    // 2. Normalize and check hostname directly (e.g. 'localhost' or raw IPs)
    if (isPrivateOrLoopbackHost(hostname)) {
      return false
    }

    // 3. Resolve host to IP and check resolved IPs
    try {
      const lookupResult = await dns.lookup(hostname, { all: true })
      for (const entry of lookupResult) {
        if (isPrivateOrLoopbackHost(entry.address)) {
          return false
        }
      }
    } catch (dnsErr) {
      // If we cannot resolve the domain, treat it as unsafe to prevent SSRF
      return false
    }

    return true
  } catch (err) {
    return false
  }
}

function isPrivateOrLoopbackHost (host: string): boolean {
  const lowerHost = host.toLowerCase().trim()

  // Handle enclosing brackets for IPv6 URLs (e.g. [::1])
  let ip = lowerHost
  if (ip.startsWith('[') && ip.endsWith(']')) {
    ip = ip.substring(1, ip.length - 1)
  }

  if (ip === 'localhost') {
    return true
  }

  const ipType = net.isIP(ip)
  if (ipType === 4) {
    const parts = ip.split('.').map(Number)
    if (parts.length !== 4 || parts.some(isNaN)) {
      return true // Malformed IP, safer to reject
    }
    const [p1, p2, p3, p4] = parts

    // 127.0.0.0/8 (Loopback)
    if (p1 === 127) return true

    // 10.0.0.0/8 (Private)
    if (p1 === 10) return true

    // 172.16.0.0/12 (Private)
    if (p1 === 172 && p2 >= 16 && p2 <= 31) return true

    // 192.168.0.0/16 (Private)
    if (p1 === 192 && p2 === 168) return true

    // 169.254.0.0/16 (Link-local, metadata)
    if (p1 === 169 && p2 === 254) return true

    // 0.0.0.0 (Unspecified)
    if (p1 === 0) return true

    // 224.0.0.0/4 (Multicast)
    if (p1 >= 224 && p1 <= 239) return true
    // 240.0.0.0/4 (Reserved)
    if (p1 >= 240) return true

    return false
  } else if (ipType === 6) {
    // IPv6 loopback: ::1, 0:0:0:0:0:0:0:1
    if (ip === '::1' || ip === '0:0:0:0:0:0:0:1' || ip === '::') {
      return true
    }

    // IPv6 Link-Local: fe80::/10 (starts with fe8, fe9, fea, feb)
    if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) {
      return true
    }

    // IPv6 Unique Local Address: fc00::/7 (starts with fc, fd)
    if (ip.startsWith('fc') || ip.startsWith('fd')) {
      return true
    }

    // IPv4-mapped IPv6 addresses (e.g., ::ffff:192.168.1.1 or ::ffff:127.0.0.1)
    if (ip.startsWith('::ffff:')) {
      const mappedIpv4 = ip.substring(7)
      return isPrivateOrLoopbackHost(mappedIpv4)
    }

    return false
  }

  return false
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (typeof url !== 'string') {
        next(new Error('Blocked illegal activity: invalid URL type'))
        return
      }
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        if (!await isSafeUrl(url)) {
          next(new Error('Blocked illegal activity: unsafe URL'))
          return
        }
        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
