/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function hasBlockedPatterns (input: string): boolean {
  if (typeof input !== 'string') return false

  // Block backslash and square brackets to prevent escapes and bracket notation
  if (input.includes('\\') || input.includes('[') || input.includes(']')) {
    return true
  }

  const lowercaseInput = input.toLowerCase()
  const blockedWords = [
    'constructor',
    'prototype',
    '__proto__',
    'process',
    'require',
    'function',
    'global',
    'window',
    'exec',
    'spawn',
    'child_process',
    'object',
    'eval',
    'reflect',
    'proxy',
    'mainmodule',
    'defineproperty',
    'defineproperties',
    'this',
    'arguments',
    'symbol',
    'getprototypeof',
    'getownproperty'
  ]

  return blockedWords.some(word => lowercaseInput.includes(word))
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      if (hasBlockedPatterns(orderLinesData)) {
        res.status(400).json({ status: 'error', data: 'Malicious activity detected.' })
        return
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
