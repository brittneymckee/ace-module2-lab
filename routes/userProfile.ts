/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { AllHtmlEntities as Entities } from 'html-entities'
import config from 'config'
import fs from 'node:fs/promises'

import * as challengeUtils from '../lib/challengeUtils'
import { themes } from '../views/themes/themes'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'

const entities = new Entities()

function favicon () {
  return utils.extractFilename(config.get('application.favicon'))
}

interface Token {
  type: 'STRING' | 'NUMBER' | 'BOOLEAN' | 'PLUS' | 'LPAREN' | 'RPAREN'
  value: any
}

function safeEval (code: string): any {
  const tokens: Token[] = []
  let i = 0
  while (i < code.length) {
    const char = code[i]

    if (/\s/.test(char)) {
      i++
      continue
    }

    if (char === '+') {
      tokens.push({ type: 'PLUS', value: '+' })
      i++
      continue
    }

    if (char === '(') {
      tokens.push({ type: 'LPAREN', value: '(' })
      i++
      continue
    }

    if (char === ')') {
      tokens.push({ type: 'RPAREN', value: ')' })
      i++
      continue
    }

    // String literals
    if (char === "'" || char === '"' || char === '`') {
      const quote = char
      let value = ''
      i++
      let closed = false
      while (i < code.length) {
        if (code[i] === '\\') {
          if (i + 1 < code.length) {
            value += code[i + 1]
            i += 2
          } else {
            value += '\\'
            i++
          }
        } else if (code[i] === quote) {
          closed = true
          i++
          break
        } else {
          value += code[i]
          i++
        }
      }
      if (!closed) {
        throw new Error('Unterminated string literal')
      }
      tokens.push({ type: 'STRING', value })
      continue
    }

    // Number literals
    if (/\d/.test(char)) {
      let numStr = ''
      while (i < code.length && /[\d.]/.test(code[i])) {
        numStr += code[i]
        i++
      }
      const num = Number(numStr)
      if (isNaN(num)) {
        throw new Error('Invalid number literal: ' + numStr)
      }
      tokens.push({ type: 'NUMBER', value: num })
      continue
    }

    // Boolean literals
    if (code.startsWith('true', i)) {
      tokens.push({ type: 'BOOLEAN', value: true })
      i += 4
      continue
    }
    if (code.startsWith('false', i)) {
      tokens.push({ type: 'BOOLEAN', value: false })
      i += 5
      continue
    }

    // Any other character is invalid and unsafe
    throw new Error('Unexpected character: ' + char)
  }

  let index = 0

  function peek (): Token | undefined {
    return tokens[index]
  }

  function consume (type: string): Token {
    const token = peek()
    if (!token || token.type !== type) {
      throw new Error(`Expected token of type ${type}, got ${token ? token.type : 'EOF'}`)
    }
    index++
    return token
  }

  function parseTerm (): any {
    const token = peek()
    if (!token) {
      throw new Error('Unexpected end of input')
    }

    if (token.type === 'STRING' || token.type === 'NUMBER' || token.type === 'BOOLEAN') {
      index++
      return token.value
    }

    if (token.type === 'LPAREN') {
      consume('LPAREN')
      const val = parseExpression()
      consume('RPAREN')
      return val
    }

    throw new Error(`Unexpected token: ${token.type}`)
  }

  function parseExpression (): any {
    let result = parseTerm()
    while (true) {
      const next = peek()
      if (next && next.type === 'PLUS') {
        consume('PLUS')
        const right = parseTerm()
        result = result + right
      } else {
        break
      }
    }
    return result
  }

  const finalValue = parseExpression()
  if (index < tokens.length) {
    throw new Error('Unexpected tokens after expression')
  }
  return finalValue
}

export function getUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    let template: string
    try {
      template = await fs.readFile('views/userProfile.pug', { encoding: 'utf-8' })
    } catch (err) {
      next(err)
      return
    }

    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress)); return
    }

    let user: UserModel | null
    try {
      user = await UserModel.findByPk(loggedInUser.data.id)
    } catch (error) {
      next(error)
      return
    }

    if (!user) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    let username = user.username

    if (username?.match(/#{(.*)}/) !== null && utils.isChallengeEnabled(challenges.usernameXssChallenge)) {
      req.app.locals.abused_ssti_bug = true
      const code = username?.substring(2, username.length - 1)
      try {
        if (!code) {
          throw new Error('Username is null')
        }
        username = safeEval(code)
      } catch (err) {
        username = '\\\\' + username
      }
    } else {
      username = '\\\\' + username
    }

    const themeKey = config.get<string>('application.theme') as keyof typeof themes
    const theme = themes[themeKey] || themes['bluegrey-lightgreen']

    if (username) {
      template = template.replace(/_username_/g, username)
    }
    template = template.replace(/_emailHash_/g, security.hash(user?.email))
    template = template.replace(/_title_/g, entities.encode(config.get<string>('application.name')))
    template = template.replace(/_favicon_/g, favicon())
    template = template.replace(/_bgColor_/g, theme.bgColor)
    template = template.replace(/_textColor_/g, theme.textColor)
    template = template.replace(/_navColor_/g, theme.navColor)
    template = template.replace(/_primLight_/g, theme.primLight)
    template = template.replace(/_primDark_/g, theme.primDark)
    template = template.replace(/_logo_/g, utils.extractFilename(config.get('application.logo')))

    try {
      const pug = (await import('pug')).default
      const fn = pug.compile(template)
      const CSP = `img-src 'self' ${user?.profileImage}; script-src 'self' 'unsafe-eval'`

      challengeUtils.solveIf(challenges.usernameXssChallenge, () => {
        return username && user?.profileImage.match(/;[ ]*script-src(.)*'unsafe-inline'/g) !== null && utils.contains(username, '<script>alert(`xss`)</script>')
      })

      res.set({
        'Content-Security-Policy': CSP
      })

      res.send(fn(user))
    } catch (err) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
    }
  }
}
