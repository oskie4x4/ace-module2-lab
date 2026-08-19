/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'
// @ts-expect-error FIXME due to non-existing type definitions for esprima
import esprima from 'esprima'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isSafeInput (input: any): boolean {
  if (typeof input !== 'string') return false

  // 1. Decode unicode and hex escapes
  let decoded = input
  try {
    decoded = input
      .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_: any, hex: string) => String.fromCodePoint(parseInt(hex, 16)))
      .replace(/\\u([0-9a-fA-F]{4})/g, (_: any, hex: string) => String.fromCharCode(parseInt(hex, 16)))
      .replace(/\\x([0-9a-fA-F]{2})/g, (_: any, hex: string) => String.fromCharCode(parseInt(hex, 16)))
  } catch (e) {
    // If decoding fails, it might be malformed, but let's be safe
  }

  // 2. Blacklisted words/patterns (lowercase)
  const blacklist = [
    'constructor',
    'prototype',
    '__proto__',
    'process',
    'global',
    'globalthis',
    'require',
    'module',
    'child_process',
    'function',
    'exec',
    'spawn',
    'import',
    'object',
    'reflect',
    'proxy',
    'symbol',
    'getprototypeof',
    'getownpropertynames',
    'getownpropertydescriptor',
    'getownpropertydescriptors',
    'defineproperties',
    'defineproperty',
    'atob',
    'btoa',
    'buffer',
    'string',
    'fromcharcode',
    'fromcodepoint',
    'unescape',
    'escape',
    'decodeuri',
    'decodeuricomponent',
    'eval',
    'safeeval',
    'concat',
    'join',
    'reverse',
    'slice',
    'substr',
    'substring',
    'mainmodule'
  ]

  const lowerDecoded = decoded.toLowerCase()

  // Check direct occurrence in decoded string
  for (const word of blacklist) {
    if (lowerDecoded.includes(word)) {
      return false
    }
  }

  // 3. Check for obfuscated occurrences (removing spaces, quotes, +)
  const cleaned = lowerDecoded.replace(/[\s'"`+]+/g, '')
  for (const word of blacklist) {
    if (cleaned.includes(word)) {
      return false
    }
  }

  // 4. Use esprima to parse and do deep inspection
  try {
    const ast = esprima.parseScript(input)
    let isSafe = true

    // Simple AST walker
    const walk = (node: any) => {
      if (!node || !isSafe) return

      if (node.type === 'Identifier') {
        if (blacklist.includes(node.name.toLowerCase())) {
          isSafe = false
          return
        }
      }

      if (node.type === 'Literal') {
        if (typeof node.value === 'string' && blacklist.includes(node.value.toLowerCase())) {
          isSafe = false
          return
        }
      }

      if (node.type === 'MemberExpression') {
        if (node.computed === true) {
          // If computed property is a string literal, check it.
          // Otherwise, we block non-numeric computed properties to prevent dynamic string construction bypasses.
          if (node.property.type === 'Literal') {
            if (typeof node.property.value === 'string') {
              if (blacklist.includes(node.property.value.toLowerCase())) {
                isSafe = false
                return
              }
            } else if (typeof node.property.value !== 'number') {
              isSafe = false
              return
            }
          } else {
            // Block complex dynamic expressions in computed property access (like obj[a + b])
            isSafe = false
            return
          }
        }
      }

      for (const key in node) {
        if (Object.prototype.hasOwnProperty.call(node, key)) {
          const child = node[key]
          if (typeof child === 'object' && child !== null) {
            if (Array.isArray(child)) {
              for (const item of child) {
                walk(item)
              }
            } else {
              walk(child)
            }
          }
        }
      }
    }

    walk(ast)
    if (!isSafe) return false
  } catch (e) {
    // If esprima fails to parse, we reject it to be safe
    return false
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''

      if (!isSafeInput(orderLinesData)) {
        res.status(400)
        return next(new Error('Blocked dangerous input'))
      }

      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
