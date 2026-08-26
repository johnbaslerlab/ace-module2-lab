/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as db from '../data/mongodb'

// vuln-code-snippet start noSqlReviewsChallenge forgedReviewChallenge
export function updateProductReviews () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const user = security.authenticatedUsers.from(req) // vuln-code-snippet vuln-line forgedReviewChallenge
    const reviewId = req.body.id

    if (typeof reviewId !== 'string') {
      res.status(400).json({ error: 'Invalid review ID' })
      return
    }

    if (!user || !user.data || !user.data.email) {
      res.status(401).json({ error: 'Unauthorized' })
      return
    }

    try {
      const review = await db.reviewsCollection.findOne({ _id: reviewId })
      if (!review) {
        res.status(404).json({ error: 'Review not found' })
        return
      }

      if (review.author !== user.data.email) {
        res.status(403).json({ error: 'Forbidden' })
        return
      }

      const result = await db.reviewsCollection.update( // vuln-code-snippet neutral-line forgedReviewChallenge
        { _id: reviewId }, // vuln-code-snippet vuln-line noSqlReviewsChallenge forgedReviewChallenge
        { $set: { message: req.body.message } },
        { multi: false } // vuln-code-snippet vuln-line noSqlReviewsChallenge
      )

      challengeUtils.solveIf(challenges.noSqlReviewsChallenge, () => { return result.modified > 1 }) // vuln-code-snippet hide-line
      challengeUtils.solveIf(challenges.forgedReviewChallenge, () => { return user?.data && result.original[0] && result.original[0].author !== user.data.email && result.modified === 1 }) // vuln-code-snippet hide-line
      res.json(result)
    } catch (err: unknown) {
      res.status(500).json(err)
    }
  }
}
// vuln-code-snippet end noSqlReviewsChallenge forgedReviewChallenge
